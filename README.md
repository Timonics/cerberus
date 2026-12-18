# Cerberus

> Production-grade authentication microservice for backend integrations.

Cerberus is a self-hosted identity provider built with [NestJS](https://nestjs.com),
[Prisma](https://www.prisma.io) and PostgreSQL. It exposes OAuth2 + JWT for
resource servers, an app-bound registration flow for SaaS integrations, and a
separate admin surface for ops + support tooling.

It's designed to be embedded into other products: register users, issue JWTs,
verify them at the gateway, and let admins manage keys / disable MFA / search the
audit log — all without writing your own identity stack.

```text
                          ┌─────────────────────────────────────┐
                          │  Cerberus (single Node process)      │
                          │                                      │
   ┌──────────┐            │   ┌──────────────────────────────┐   │
   │ Acme CRM │────HTTPS──▶│   │ Public listener   (:3000)  │   │
   └──────────┘            │   │  /v1/* + /graphql + /api-docs│   │
                          │   └──────────────────────────────┘   │
                          │   ┌──────────────────────────────┐   │
   ┌──────────┐            │   │ Admin listener   (:3001)  │   │
   │ Operator │──API key──▶│   │  /admin/* + /admin/docs       │   │
   └──────────┘            │   └──────────────────────────────┘   │
                          │                                      │
                          │   ┌──────────────────────────────┐   │
                          │   │ Postgres + Redis (external)   │   │
                          │   └──────────────────────────────┘   │
                          └─────────────────────────────────────┘
```

## Why Cerberus?

- **Dual-listener architecture** — public API and admin API on separate ports
  with independent auth (JWT vs API-key) and independent IP policies.
- **App-bound org resolution** — third-party apps register, get an org, and
  every user who signs up through that app lands in that org. Cross-app session
  replay is blocked at the use-case layer.
- **Domain-Driven Design** with a clean dependency direction: domain layer has
  zero Nest imports. Application layer = use-cases. Infrastructure layer =
  Prisma / Redis / argon2. HTTP / GraphQL live in interfaces/.
- **Stable error codes** — every error returns `{"code": "context.specific.thing",
  "message": "..."}`. Clients branch on `code`, not on HTTP status.
- **Scalar API docs** — interactive OpenAPI 3.1 + bearer-JWT "Authorize" button
  at `/api-docs` (public) and `/admin/docs` (admin).
- **Audit log wired to every state-changing operation** — `identity.user.registered`,
  `authentication.login.succeeded`, `admin.user.mfa_disabled`, etc.

## Quick start

```bash
# 1. Clone + install
git clone https://github.com/Timonics/cerberus.git
cd cerberus
npm ci

# 2. Boot Postgres + Redis + Mailpit (dev SMTP catcher)
npm run infra:up

# 3. Apply migrations + start
cp .env.example .env
npx prisma migrate deploy
npm run start:dev
```

The public listener is now on `http://localhost:3000` and the admin listener
on `http://localhost:3001`. Smoke-test:

```bash
curl http://localhost:3000/health
curl http://localhost:3001/admin/health
# Scalar API docs:
open http://localhost:3000/api-docs
open http://localhost:3001/admin/docs
```

## Architecture

### Bounded contexts

Each context is a `*.module.ts` with `domain/`, `application/`, `infrastructure/`,
and `interfaces/` subdirectories.

| Context | Responsibility |
|---------|----------------|
| `identity` | User registration, profile management, MFA enrollment, password change |
| `authentication` | Login, refresh-token rotation, session management, JWT issuance |
| `authorization` | JWKS, token introspection, signing-key rotation, OAuth2 grants |
| `engagement` | Email verification, password reset, audit log read |
| `administration` | Admin API keys, user override (force-disable MFA), audit search |
| `apps` | Third-party application registration + key rotation |
| `shared` | Domain kernel (errors, events, clock, IDs, persistence port) |

The dependency direction is strict: `domain → (nothing)`, `application → domain`,
`infrastructure → application + domain`, `interfaces → application`. Anything
importing from `@nestjs/*` outside the `interfaces/` and `infrastructure/` layers
is a bug.

### Dual NestApplication

A single Node process runs two `NestFactory.create()` instances:

- **Public** (`AppModule`, port 3000) — every endpoint under `/v1/*` plus `/graphql`
  and `/api-docs`. Open for client apps, web frontends, mobile apps.
- **Admin** (`AdminModule`, port 3001) — every endpoint under `/admin/*` and
  `/admin/docs`. API-key auth + IP allowlist. For ops tooling only.

Both share the same Postgres + Redis instances but have independent DI containers,
independent log streams, and independent crash domains.

### Authentication flow

Cerberus supports two patterns for the public surface:

**Pattern 1: Resource Owner Password Credentials (RFC 6749 §4.3)**

```text
Client                                          Cerberus
  │                                                 │
  ├──POST /v1/auth/login ────────────────────────▶│
  │   { email, password }                          │
  │                                                 │
  ◀── 200 { refreshToken, accessToken } ──────────┤
  │                                                 │
  ├──POST /v1/oauth/token ───────────────────────▶│
  │   grant_type=refresh_token                     │
  │   &refresh_token=...                           │
  │                                                 │
  ◀── 200 { access_token, expires_in } ──────────┤
  │                                                 │
  ├──GET /v1/auth/sessions ─────────────────────▶│
  │   Authorization: Bearer <accessToken>          │
  │                                                 │
  ◀── 200 [ { id, deviceLabel, ... } ] ──────────┤
```

**Pattern 1b: MFA-enabled accounts (two-step login)**

When the user has MFA enabled, login does NOT return tokens — it returns a
pending state and a short-lived, `mfa:verify`-scoped JWT:

```text
Client                                          Cerberus
  │                                                 │
  ├──POST /v1/auth/login ───────────────────────▶│
  │   { email, password }                           │
  │                                                 │
  ◀── 200 { mfaRequired: true, mfaToken,           │
  │         sessionId }                             │
  │                                                 │
  ├──POST /v1/identity/mfa/verify ───────────────▶│
  │   Authorization: Bearer <mfaToken>              │
  │   { sessionId, code }  (or mfaCode inline in    │
  │    the original login body)                     │
  │                                                 │
  ◀── 200 { accessToken, refreshToken,              │
  │         mfaVerified: true } ───────────────────┤
```

Until `mfa/verify` succeeds, the session's `mfaVerified` flag is false and
**every token-issuing path refuses it**: `POST /v1/auth/refresh` and the
OAuth2 refresh_token grant both return 401 `authentication.mfa.required`.
There is no way to turn a password into a token without the second factor.

**Pattern 2: App-bound login**

When you register an app, you bind it to a default organization. Users who
register through that app land in that org, and their sessions are scoped to
it — they can't be replayed against a different app's endpoints.

```text
Client                                          Cerberus
  │                                                 │
  ├──POST /v1/identity/register ────────────────▶│
  │   X-Cerberus-App-Id: <app uuid>                │
  │   X-Cerberus-App-Secret: <plaintext key>        │
  │   { email, password }                           │
  │                                                 │
  ◀── 201 { userId, organizationSlug, ... } ───────┤
```

## Configuration

All config is loaded from environment variables. The full set lives in
[`.env.example`](.env.example). The minimum required to boot:

| Var | Default | Notes |
|-----|---------|-------|
| `DATABASE_URL` | `postgresql://cerberus:***@localhost:5434/cerberus` | Postgres DSN. The CI workflow uses port 5432. |
| `REDIS_URL` | `redis://localhost:6384` | For login-attempt counters + rate-limit. |
| `PORT` | `3000` | Public listener. |
| `ADMIN_PORT` | `3001` | Admin listener. |
| `JWT_ISSUER` | `cerberus` | The `iss` claim on every JWT. |
| `JWT_AUDIENCE_DEFAULT` | `cerberus-clients` | The `aud` claim. |
| `ACCESS_TOKEN_TTL` | `900` | Seconds (15 min). |
| `REFRESH_TOKEN_TTL` | `2592000` | Seconds (30 days). |
| `TOKEN_SECRET` | `CHANGEME_AT_LEAST_32_CHARS_PLEASE_01` (dev default) | HMAC master secret (32+ chars). Rejected at boot when `NODE_ENV=production` if left at the dev default. Also derives the outbox-encryption and reset/verification token keys. Generate with `openssl rand -base64 48`. |
| `ADMIN_LOOKUP_SECRET` | `CHANGEME_AT_LEAST_32_CHARS_PLEASE_01` (dev default) | HMAC secret for admin-key lookup tokens. Same production rejection as `TOKEN_SECRET`. |
| `MFA_SECRET_KEY` | `CHANGEME_AT_LEAST_32_CHARS_PLEASE_01` (dev default) | AES key for TOTP-secret encryption at rest (`mfa_secrets.secret` is stored as `v1:...` ciphertext). Required in production. |
| `MFA_PENDING_TOKEN_TTL` | `600` | Seconds. Lifetime of the `mfaToken` issued by login when the second factor is still outstanding. Issuance is capped at 10 pending tokens / hour / email so the flow can't be used to mint unlimited scoped JWTs. |
| `TRUST_PROXY_HOPS` | `1` | Trusted reverse-proxy hops for the **public** listener (X-Forwarded-For parsing). |
| `ADMIN_TRUST_PROXY_HOPS` | `0` | Same for the **admin** listener. Keep at 0 unless a real reverse proxy fronts port 3001 — 1+ lets clients spoof XFF past the IP allowlist. |
| `GRAPHQL_INTROSPECTION` | on outside production, off in production | Enables the SDL introspection query. Decided by the env validator; these vars override. |
| `GRAPHQL_PLAYGROUND` | on outside production, off in production | Enables the Apollo Sandbox / GraphQL tooling UI. |
| `EMAIL_TRANSPORT` | `log` | `log` \| `smtp` \| `sendgrid`. `log` writes to stdout; `smtp` needs the SMTP_* block; `sendgrid` needs `SENDGRID_API_KEY`. |
| `SIGNING_KEY_ENCRYPTION_KEY` | dev default | Base64 of 32 bytes (`openssl rand -base64 32`). Encrypts JWT signing private keys at rest (AES-256-GCM). **Required in production.** To change it, move the old value to `SIGNING_KEY_ENCRYPTION_KEY_PREVIOUS`, set the new one and restart (keys are re-sealed at boot), then remove the previous value. |
| `SIGNING_KEY_ENCRYPTION_KEY_PREVIOUS` | empty | Only while changing the encryption key (see above). |
| `SIGNING_KEY_ROTATION_DAYS` | `30` | Scheduled signing-key rotation interval; `0` turns it off. |
| `SIGNING_KEY_PREPUBLISH_SECONDS` | `3600` | How long a new key is published in the JWKS before it signs (never less than `JWKS_MAX_AGE_SECONDS`). |
| `JWKS_MAX_AGE_SECONDS` | `300` | `Cache-Control: max-age` of `/.well-known/jwks.json`. |
| `JWT_MFA_AUDIENCE` | `cerberus-mfa` | Audience of MFA-pending login tokens. Must differ from `JWT_AUDIENCE_DEFAULT`, so pending tokens fail verification everywhere an access token is expected. |
| `ADMIN_IP_ALLOWLIST` | `127.0.0.1/32,::1/128` | CIDR list for the admin listener. On Railway, the private network range (see docs/deployment.md). |
| `PUBLIC_APP_REGISTRATION` | on outside production, off in production | Whether the public API may register apps (`POST /v1/apps`, GraphQL `registerApp`). In production apps are registered on the admin plane. |
| `EMAIL_PUBLIC_URL` | `http://localhost:3000` | Used to build email-verification + password-reset links. |

See [`src/config/configuration.ts`](src/config/configuration.ts) for the full
typed shape and [`src/config/env.validation.ts`](src/config/env.validation.ts)
for the Joi schema.

## API surface

### Public listener — port 3000

Every endpoint documented in [`src/openapi.yaml`](src/openapi.yaml).
Interactive: [`http://localhost:3000/api-docs`](http://localhost:3000/api-docs).

| Group | Endpoints |
|-------|-----------|
| Identity | `POST /v1/identity/register`, `PATCH /v1/identity/me`, `POST /v1/identity/change-password`, `POST /v1/identity/mfa/enable`, `POST /v1/identity/mfa/confirm`, `POST /v1/identity/mfa/disable`, `POST /v1/identity/mfa/verify` |
| Auth | `POST /v1/auth/login`, `POST /v1/auth/refresh`, `POST /v1/auth/logout`, `GET /v1/auth/sessions`, `POST /v1/auth/sessions/{id}/revoke` |
| OAuth2 | `POST /v1/oauth/token`, `POST /v1/oauth/introspect`, `POST /v1/oauth/revoke`, `GET /.well-known/jwks.json` |
| Engagement | `POST /v1/engagement/email-verification/{request,confirm}`, `POST /v1/engagement/password-reset/{request,confirm}`, `GET /v1/engagement/audit-log/me` |
| Apps | `POST /v1/apps`, `PATCH /v1/apps/{id}/rotate-key`, `DELETE /v1/apps/{id}` |
| GraphQL | `POST /graphql` (Apollo Sandbox at the same URL) |
| Docs | `GET /api-docs` (Scalar UI) |
| Health | `GET /health` |

GraphQL operations are documented in [`src/graphql/types/*.graphql`](src/graphql/types/).
Both surfaces share the same use-cases — GraphQL is just a second transport.

App-management mutations mirror the REST gates: `registerApp` follows
`PUBLIC_APP_REGISTRATION` like `POST /v1/apps` (open in development, off in
production — register apps on the admin plane there); `rotateAppKey` and `revokeApp` require the app's own
current credentials — the `X-Cerberus-App-Id` + `X-Cerberus-App-Secret`
headers must verify, and the mutation's `id` argument must equal the
`X-Cerberus-App-Id` header. Every failure mode collapses into `FORBIDDEN`
so the mutations can't be used as an app-existence oracle.

### Admin listener — port 3001

Every endpoint documented in [`src/openapi-admin.yaml`](src/openapi-admin.yaml).
Interactive: [`http://localhost:3001/admin/docs`](http://localhost:3001/admin/docs).

All `/admin/*` endpoints require:

1. The caller IP is in the `ADMIN_IP_ALLOWLIST` CIDR list (checked first;
   otherwise 403 `admin.ip_not_allowed`).
2. `Authorization: Bearer <admin key>`. Keys look like
   `cerb_admin_<id>_<secret>`; mint the first with
   `npm run bootstrap -- --issue-admin-key <name>`.
3. The key holds the route's **permission** (403 `admin.permission_denied`
   otherwise):

| Permission | Routes |
|---|---|
| `admin-keys:manage` | `POST/GET /admin/api-keys`, `DELETE /admin/api-keys/:id` |
| `orgs:manage` | `POST /admin/orgs`, `POST /admin/orgs/:slug/owner` |
| `apps:manage` | `POST/GET /admin/apps`, `DELETE /admin/apps/:id` |
| `signing-keys:rotate` | `POST /admin/keys/rotate` |
| `users:read` / `users:support` | `GET /admin/users/:id` / `POST /admin/users/:id/disable-mfa` |
| `audit:read` | `GET /admin/audit-log` |
| `outbox:read` | `GET /admin/outbox/dead` |
| `services:manage` | `/admin/services/*`, `GET /admin/orgs/:slug/services` |

`*` grants everything (the bootstrap key has it). A key can only issue keys
with permissions it holds itself. Keys issued before the `cerb_admin_` format
keep working, with full permissions, until they expire.

The admin routes exist only on the admin listener: the public port does
not serve them, and never accepts admin keys.

#### Admin CLI

Inside the service's environment (in production: `railway ssh`, then
`node dist/cli/admin.js …`):

```bash
npm run admin -- help
npm run admin -- orgs create --slug acme-org --name "Acme Corp"
npm run admin -- orgs assign-owner --slug acme-org --email owner@acme.com
npm run admin -- apps register --name EQ --contact-email ops@acme.com \
  --org acme-org --scopes content:write
npm run admin -- apps list
npm run admin -- admin-keys issue --name auditor --permissions audit:read
npm run admin -- signing-keys list
npm run admin -- signing-keys rotate [--compromised]
```

There is **no admin JWT** — operators use the API key directly.

## Integration guide

### 1. Stand up Cerberus

```bash
git clone https://github.com/Timonics/cerberus.git
cd cerberus
npm ci
cp .env.example .env
# Edit .env to point at your Postgres + Redis
npm run infra:up       # only if you want the docker-compose stack
npx prisma migrate deploy
npm run start:prod     # or `npm run start:dev` for hot-reload
```

Verify the public listener:

```bash
curl -sf http://localhost:3000/health
# → {"status":"ok","timestamp":"...","uptime":...}
```

### 1b. First-run bootstrap (production)

The service creates its first signing key at boot, and rotates it on its own
(see **Signing keys** below). What a fresh deployment lacks is an admin API
key — and the admin API that mints admin keys needs one. Run the bootstrap
once, where the service's own environment is available — e.g. inside the
deployed container (`railway ssh`, then `npm run bootstrap -- …`) or with
`railway run npm run bootstrap -- …` if the database is reachable from your
machine:

```bash
npm run bootstrap -- --org-slug acme-org --org-name "Acme Corp" --issue-admin-key ops-admin
# signing key: CREATED (kid …)
# organization: CREATED (acme-org)
# admin key: CREATED (id …)
#   Authorization: Bearer <shown ONCE — store it>
```

The signing key and organization steps are idempotent; every
`--issue-admin-key` run mints another key.

### Signing keys

Tokens are signed with RS256 keys that Cerberus manages itself:

- **At rest** the private keys are encrypted (AES-256-GCM under
  `SIGNING_KEY_ENCRYPTION_KEY`, bound to each key's `kid`). Keys stored in
  clear by older versions are sealed at boot.
- **Scheduled rotation** every `SIGNING_KEY_ROTATION_DAYS`. The next key is
  published in the JWKS `SIGNING_KEY_PREPUBLISH_SECONDS` before it signs, so
  verifiers with a cached JWKS (`Cache-Control: max-age=JWKS_MAX_AGE_SECONDS`)
  already know it. The old key keeps verifying for the longest token
  lifetime plus 5 minutes, then leaves the JWKS.
- **Rotate now**: `npm run bootstrap -- --rotate-signing-key`, or
  `POST /admin/keys/rotate` on the admin listener.
- **Compromised key**: add `--compromised` (or send
  `{"compromised": true}`). The old keys stop verifying immediately —
  every token they signed dies and users log in again.

Registering never makes anyone OWNER of an existing organization (and
there is no way to join an org by naming its slug). Once the person who
should own it has an account, assign them:

```bash
npm run bootstrap -- --org-slug acme-org --assign-owner owner@acme.com
# owner: owner@acme.com is now OWNER of acme-org
```

They move into the org (V1 users belong to one org).

Then register service apps — in production on the admin plane (the public
`POST /v1/apps` is off there). A service app that writes an organization's
content (e.g. EQ writing into calliope) needs the `content:write` scope and
must be bound to that organization:

```bash
node dist/cli/admin.js apps register --name EQ --contact-email ops@acme.com \
  --org acme-org --scopes content:write
# app registered: EQ
#   client_id (X-Cerberus-App-Id):         …
#   client_secret (X-Cerberus-App-Secret): cerb_app_…   (shown ONCE)
```

(or `POST /admin/apps` on the admin listener with an `apps:manage` key).

The app then gets tokens with `POST /v1/oauth/token`
(`grant_type=client_credentials`, `client_id=<app id>`,
`client_secret=<apiKey>`, `scope=content:write`).

### 2. Register your application

If you're integrating Cerberus into a SaaS product, register an app first. The
app gets its own API key + binds to a default organization. Every user who
signs up through that app lands in that org. Locally the public endpoint is
open (`PUBLIC_APP_REGISTRATION` defaults to on outside production); in
production use the admin CLI or `POST /admin/apps`.

```bash
curl -X POST http://localhost:3000/v1/apps \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Acme CRM",
    "defaultOrgSlug": "acme-org",
    "contactEmail": "ops@acme.com",
    "ttlSeconds": 31536000
  }'
# → 201 { "app": {...}, "apiKey": "..." }
# ↑ STORE THE apiKey IMMEDIATELY. It is shown ONCE.
```

You'll need to seed the `acme-org` first. Operators with an admin API key
can pre-create empty orgs via `POST /admin/orgs` with
`{slug, name, description?}` (see the admin listener section below). The
fastest local path without an admin key:

```bash
docker exec cerberus-postgres psql -U cerberus -d cerberus -c \
  "INSERT INTO organizations (id, slug, name, \"createdAt\", \"updatedAt\")
   VALUES (gen_random_uuid(), 'acme-org', 'Acme Corp', NOW(), NOW());"
```

### 3. Register users through your app

```bash
curl -X POST http://localhost:3000/v1/identity/register \
  -H 'Content-Type: application/json' \
  -H 'X-Cerberus-App-Id: <app uuid from step 2>' \
  -H 'X-Cerberus-App-Secret: <plaintext key from step 2>' \
  -d '{
    "email": "alice@acme-customer.com",
    "password": "correct-horse-battery-staple",
    "displayName": "Alice Example"
  }'
# → 201 { userId, organizationSlug: "acme-org", ... }
```

If you skip the `X-Cerberus-App-*` headers, Cerberus falls back to email-domain
matching (if you've populated the `OrganizationDomain` table) or auto-creates a
personal org.

### 4. Authenticate users

```bash
LOGIN=$(curl -s -X POST http://localhost:3000/v1/auth/login \
  -H 'Content-Type: application/json' \
  -H 'X-Cerberus-App-Id: <app uuid>' \
  -H 'X-Cerberus-App-Secret: <app key>' \
  -d '{"email": "alice@acme-customer.com", "password": "correct-horse-battery-staple"}')

ACCESS_TOKEN=$(echo "$LOGIN" | jq -r .accessToken)
REFRESH_TOKEN=$(echo "$LOGIN" | jq -r .refreshToken)
```

### 5. Call protected endpoints

```bash
curl http://localhost:3000/v1/auth/sessions \
  -H "Authorization: Bearer $ACCESS_TOKEN"
# → 200 [{ id, deviceLabel, ipAddress, expiresAt, ... }]
```

For resource servers in another language, verify the JWT with your JWKS client.
For Node:

```typescript
import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL(`${BASE_URL}/.well-known/jwks.json`));

async function verify(token: string) {
  const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
    issuer: 'cerberus',
    audience: 'cerberus-clients',
  });
  return {
    userId: payload.sub,
    organizationSlug: payload.org ?? null,
    role: payload.role ?? null,
    scopes: (payload.scope as string)?.split(' ').filter(Boolean) ?? [],
  };
}
```

For Python:

```python
import jwt
from jwt import PyJWKClient

jwks = PyJWKClient(f"{BASE_URL}/.well-known/jwks.json")

def verify(token: str) -> dict:
    signing_key = jwks.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        issuer="cerberus",
        audience="cerberus-clients",
    )
```

### 6. Refresh access tokens

Access tokens expire after 15 minutes. Refresh them via:

```bash
curl -X POST http://localhost:3000/v1/auth/refresh \
  -H 'Content-Type: application/json' \
  -H 'X-Cerberus-App-Id: <app uuid>' \
  -H 'X-Cerberus-App-Secret: <app key>' \
  -d "{\"refreshToken\": \"$REFRESH_TOKEN\"}"
# → 200 { accessToken, refreshToken (rotated), ... }
```

The new refresh token replaces the old one. **Reuse detection**: if an attacker
uses the old token, the entire family is mass-revoked. Persist the rotated token
on every refresh.

### 7. Use GraphQL instead of REST

`POST /graphql` accepts the same `Authorization: Bearer <accessToken>`. Apollo
Sandbox is mounted at the same URL. Example introspection:

```graphql
query Me {
  me {
    id
    email
    displayName
    organization { id slug name }
    mfaEnabled
  }
}
```

## Operations

### Postman collection

The repo ships a Postman collection at [`postman/Cerberus.postman_collection.json`](postman/).
It has 45 requests across 16 folders (Identity, Auth, Sessions, OAuth2, Engagement,
Apps, Admin, GraphQL, Examples). The first-run sequence is `Identity/register →
OAuth/token → Identity/me` (the server creates its signing key at boot). Login scripts auto-save `accessToken` and
`refreshToken` to collection variables.

```bash
npm run postman:generate
# → writes postman/Cerberus.postman_collection.json
# → writes postman/Cerberus.{dev,staging}.postman_environment.json
```

### Database migrations

```bash
# Dev: create a new migration after editing prisma/schema.prisma
npx prisma migrate dev --name <description>

# CI / production: apply pending migrations
npx prisma migrate deploy

# Reset DB (DESTRUCTIVE — dev only)
npx prisma migrate reset
```

### Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) runs a gated DAG on every push
to `master` and every PR:

- **verify** — prettier check, ESLint (max-warnings 0), unit tests, build,
  generated-artifact check.
- **integration** *(needs verify)* — migrations against a fresh Postgres,
  server-boot smoke test, then the full e2e suite against service-container
  Postgres + Redis. The e2e setup seeds a signing key on fresh databases
  (`test/global-setup.ts`) and shares one Prisma client per worker to avoid
  engine churn.
- **security** *(needs verify)* — `npm audit` (blocks on CRITICAL) and a
  Trivy filesystem scan (lockfile, config, secrets).
- **sbom** *(needs verify)* — CycloneDX SBOM via syft (30-day artifact),
  license gate (`scripts/check-licenses.mjs`, permissive licenses only),
  and a Trivy scan of the SBOM itself against OSV/NVD.
- **docker** *(needs integration + security + sbom)* — image build + Trivy
  image scan. No push: Railway deploys from the repo.
- **dependency review** *(PRs only)* — blocks PRs introducing CRITICAL
  vulnerabilities or copyleft licenses, with a summary comment.

Severity policy is CRITICAL-only across the security gates until the
high-severity dependency backlog (NestJS / Prisma / nodemailer upgrades,
triaged in `docs/deployment.md`) is cleared; tighten to HIGH after that.

### Deployment

Full guide: [`docs/deployment.md`](docs/deployment.md) (Railway).

Short version: `npm run build` then `node dist/main.js`. Both listeners bind
in parallel via `Promise.all([bootstrapPublicApp(), bootstrapAdminApp()])` —
a single Node process. In production, run Postgres + Redis as managed services
and point `DATABASE_URL` / `REDIS_URL` at them. Set `EMAIL_TRANSPORT=smtp` (or
`sendgrid`) and provide the SMTP_*/SENDGRID_* block. Run
`npx prisma migrate deploy` at deploy time, before the process starts.

### Auditing

Every state-changing use-case writes an `identity.*`, `authentication.*`, `apps.*`,
or `admin.*` event to the `audit_logs` table. Stable event-type codes are listed
in [`src/engagement/domain/value-objects/audit-event-type.ts`](src/engagement/domain/value-objects/audit-event-type.ts).
The admin endpoint `GET /admin/audit-log?userId=X&eventType=Y` searches by either
filter (V1 rejects unbounded queries).

## V1.5 limitations and roadmap

Tracked in code as `// V1.5 will add` comments. Highlights:

- **Per-email rate limiting** — done. Beyond the per-IP buckets, the
  throttle guard keeps a separate per-email counter (default
  10/min/email/route) so an attacker rotating IPs against one account
  still hits a ceiling; the OAuth password grant feeds the caller's
  email into the same bucket. See `src/common/throttle.guard.ts` and
  `RATE_LIMIT_PER_EMAIL_MAX`.
- **Outbox pattern for events** — implemented and live. Use-cases persist
  events to `outbox_events` inside the same transaction; `OutboxRelay`
  polls every 1s and re-publishes through the in-process `EventBus`.
  Crashing between commit and the relay tick now leaves the event
  durably stored rather than dropped. Subscribers (`MailSenderDispatcher`,
  `EngagementAuditLogHandler`) are idempotent so the relay is safe
  to re-publish after a crash. See `src/shared/infrastructure/events/`.
- **Mail-sender subscriber for engagement events** — wired now and
  verified live (Mailpit receives both `engagement.email_verification.requested`
  and `engagement.password_reset.requested` events). `EMAIL_TRANSPORT=sendgrid`
  is configured but hasn't been live-tested against the real SendGrid API.
- **Replace `X-User-Id` placeholder auth** — done in V1.5 (JwtAuthGuard +
  @CurrentUser). The `Authorization: Bearer *** header is required
  for all authenticated endpoints.
- **Cron cleanup of expired rows** — done. Expired/outlived rows in
  `email_verifications`, `password_resets`, `mfa_secrets`, `sessions`,
  and processed `outbox_events` (after `CLEANUP_OUTBOX_TTL_DAYS`,
  default 7 — counted from the event's creation so dead-lettered rows
  are purged too) are reaped by the cleanup module's scheduled sweep.
  See `src/cleanup/`.
- **HTTP hardening** — body limit (100 KiB) + 30s request/response
  timeouts configurable via `HTTP_BODY_LIMIT_BYTES`,
  `HTTP_REQUEST_TIMEOUT_MS`, `HTTP_RESPONSE_TIMEOUT_MS`.
- **`POST /admin/orgs`** — done in V1.5. Operators can pre-create empty
  orgs (`POST /admin/orgs` with `{slug, name, description?}`).
- **Auto-revoke old key on rotation** — done in V1.5. The previous
  `AppApiKey` row is marked `revokedAt = now()` in the same tx as
  the rotation; the new key is the only one that authenticates.
- **Audit log coverage** — done. 35 event types defined in
  `AUDIT_EVENT_TYPES`, all 35 actually written, including the
  2026-10-19 additions (refresh reuse/family revocation, MFA-pending
  refresh, login throttling, MFA verify outcomes, password-reset
  rotation, opaque duplicate registration, domain-based org joins).
  Missing ones (account lockout, email verified, all 4 engagement
  events, both token events, admin audit searched, admin organization
  created) wired through either in-use-case calls or the
  `EngagementAuditLogHandler` cross-context subscriber.

## Contributing

1. Fork the repo, create a branch off `master`
2. `npm ci` + `cp .env.example .env` + `npm run infra:up`
3. Make your change. Keep the architecture: domain has zero Nest imports.
4. Update the OpenAPI spec + GraphQL SDL + Postman collection for any
   endpoint change.
5. `npm run build` (exit 0), `npm run lint` (0 errors / 0 warnings)
6. Open a PR. The PR template includes a checklist.

## Project layout

```text
src/
├── apps/                    # Public + admin NestApplication bootstraps
├── authentication/          # Login, sessions, refresh tokens
├── authorization/           # JWT, JWKS, OAuth2 grants, signing-key rotation
├── engagement/              # Email verification, password reset, audit log
├── identity/                # User registration, profile, MFA
├── administration/          # Admin keys + audit search + user override
├── apps/                    # Third-party application registration
├── graphql/                 # Schema-first SDLs + resolvers + context
│   ├── types/               # *.graphql SDL files (source of truth)
│   ├── models/              # TS arg/input DTOs for resolvers
│   └── guards/              # GraphQL auth guard
├── shared/                  # Domain kernel + interfaces
├── common/                  # Cross-cutting helpers (artifact-loader, etc.)
├── prisma/                  # PrismaService (singleton)
├── redis/                   # RedisService (login-attempt counter)
├── health/                  # /health + /ready
├── config/                  # ConfigModule + env validation
└── main.ts                  # Boots both apps in parallel

prisma/
├── schema.prisma            # 16 models, 5 enums
└── migrations/              # 5 SQL migrations

postman/                     # Postman collection + 2 env files
docker-compose.yml           # Postgres + Redis + Mailpit for local dev
.github/workflows/ci.yml     # GitHub Actions CI
src/openapi.yaml             # Public OpenAPI 3.1 spec (25 paths)
src/openapi-admin.yaml       # Admin OpenAPI 3.1 spec (6 paths)
```

## License

UNLICENSED — internal project at Timonics. Contact maintainers before
redistributing.
