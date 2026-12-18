# Cerberus — deployment guide (Railway)

This document covers deploying Cerberus to [Railway](https://railway.app):
service layout, required environment variables, migrations, and how the
GitHub pipeline gates releases.

## 1. Service layout

Cerberus runs as a single Node process with two HTTP listeners (public
`:PORT`, admin `:ADMIN_PORT`). On Railway, provision:

| Service        | Railway plugin          | Notes                                                            |
| -------------- | ----------------------- | ---------------------------------------------------------------- |
| `cerberus`     | GitHub repo (this one)  | Node 22 runtime, builds and starts from the repo                 |
| `redis`        | Redis (Valkey) plugin     | Railway injects `REDIS_URL`                                      |
| (optional) SMTP | any SMTP provider        | Use `EMAIL_TRANSPORT=smtp` or `sendgrid`; no Railway plugin needed |

Postgres can be either the Railway PostgreSQL plugin (`${{Postgres.DATABASE_URL}}`)
or an external provider such as Supabase — see the next section.

### Postgres via Supabase

`schema.prisma` declares a single connection — `url = env("DATABASE_URL")`,
no `directUrl`. Prisma uses it for both runtime queries and
`prisma migrate deploy`, so it must be a connection migrations can run on.

Set it as a plain variable on the cerberus service (Supabase is external to
Railway, so no `${{...}}` reference — paste the string):

- **`DATABASE_URL`** — the **direct** connection string from Supabase
  (Project Settings → Database; port 5432) with `?sslmode=require` appended.
  Do NOT use the Connection Pooling string (port 6543, PgBouncer) here —
  Prisma Migrate cannot run through transaction pooling, and the start
  command's `migrate deploy` would fail on every deploy.

Caveats: without a pooler, the app's connection pool talks straight to
Supabase, so its connection limits bound your deploy's concurrency — keep
the pool modest. Queries also cross the public internet; pick a Supabase
region close to Railway (`us-west1`) when you can. It's fine for an auth
service's query patterns. If you later outgrow the direct connection and
need PgBouncer pooling, reintroduce `directUrl = env("DIRECT_URL")` in
`schema.prisma` and set the two strings separately again.

## 2. Build & start commands

The service deploys from the repo `Dockerfile` (node:22-alpine,
multi-stage). No build command is needed — the image compiles the app
itself. **Leave the start command EMPTY**: the image's entrypoint
(`docker/entrypoint.sh`, baked into the runtime stage) runs
`prisma migrate deploy` and then `exec node dist/main.js`.

Do NOT set a custom start command such as
`npx prisma migrate deploy && node dist/main.js` — Railway replaces the
image's CMD with it while ENTRYPOINT stays in place, and the entrypoint
would then try (and fail) to exec that string as a binary.

The entrypoint's migrate step applies pending migrations on every
deploy before the server binds — it is idempotent and fails loudly
rather than skipping. To run migrations manually instead, use
`railway run npx prisma migrate deploy`.

## 3. Required environment variables

Generate secrets with `openssl rand -base64 48`. **The dev defaults are
rejected at boot when `NODE_ENV=production`.**

| Variable              | Purpose                                                        |
| --------------------- | -------------------------------------------------------------- |
| `NODE_ENV`            | `production`                                                   |
| `TOKEN_SECRET`        | HMAC key for email-verification / password-reset tokens, and encryption of tokens held in the outbox (32+ chars) |
| `ADMIN_LOOKUP_SECRET` | HMAC key for **legacy** admin-key lookup tokens (32+ chars). Only keys issued before `cerb_admin_` keys use it; changing it invalidates those |
| `MFA_SECRET_KEY`      | AES-256-GCM key for TOTP secrets at rest (32+ chars)           |
| `JWT_ISSUER` / `JWT_AUDIENCE_DEFAULT` | Issuer/audience claims of access tokens     |
| `SIGNING_KEY_ENCRYPTION_KEY` | Base64 of 32 bytes (`openssl rand -base64 32`): encrypts signing private keys at rest. **Store it safely.** With a wrong or lost key the service refuses to boot (it can't read its signing keys); recover with `node dist/cli/bootstrap.js --rotate-signing-key --compromised`, which replaces every key (all users log in again) |
| `JWT_MFA_AUDIENCE`    | Audience of MFA-pending tokens (default `cerberus-mfa`; must differ from `JWT_AUDIENCE_DEFAULT`) |
| `EMAIL_TRANSPORT`     | `smtp` (set `SMTP_*`) or `sendgrid` (set `SENDGRID_API_KEY`)   |

Inherited from Railway plugins: `DATABASE_URL`, `REDIS_URL`. `PORT` is set by
Railway (public listener); set `ADMIN_PORT=3001` as a separate variable.

### Admin listener exposure

The admin listener (`ADMIN_PORT`) enforces an IP allowlist
(`ADMIN_IP_ALLOWLIST`). Railway apps sit behind a shared load balancer with
varying egress IPs, so the allowlist alone will not recognize you. Options,
in order of preference:

1. **Keep the admin port unexposed** (the chosen setup). Do not create a
   public domain/port mapping for `ADMIN_PORT`. Operators run the admin CLI
   inside the container (`railway ssh`, then `node dist/cli/admin.js …`);
   other services in the same Railway project reach the admin API over the
   private network (`http://<service>.railway.internal:3001`). Set
   `ADMIN_IP_ALLOWLIST=127.0.0.1/32,::1/128,fd12::/16` — loopback for the
   CLI's own calls, `fd12::/16` for Railway's private IPv6 network — and
   leave `ADMIN_TRUST_PROXY_HOPS=0` (no proxy sits in front of a private
   port).
2. If you must expose it, set `ADMIN_TRUST_PROXY_HOPS=1` **and** restrict
   `ADMIN_IP_ALLOWLIST` to your office/static egress IPs. Never set
   `ADMIN_TRUST_PROXY_HOPS=1` while allowing `0.0.0.0/0`.

## 4. Release pipeline (GitHub Actions)

A gated DAG (`.github/workflows/ci.yml`) runs on every push to `master` and
every PR:

- **verify** — prettier check, ESLint, unit tests, build, artifact check.
- **integration** *(needs verify)* — migrations, server-boot smoke test,
  full e2e suite against service-container Postgres + Redis.
- **security** *(needs verify)* — `npm audit --audit-level=critical` and a
  Trivy filesystem scan (lockfile, config, secrets), CRITICAL-gated.
- **sbom** *(needs verify)* — CycloneDX SBOM via syft (uploaded as a 30-day
  artifact), license gate (`scripts/check-licenses.mjs`), Trivy SBOM scan
  against OSV/NVD.
- **docker** *(needs integration + security + sbom)* — image build + Trivy
  image scan. **No push** — Railway deploys from the repo, so the image
  exists purely to prove the Dockerfile produces a clean runtime. (Flip
  `push:` on and add GHCR login + `packages: write` if a registry path is
  ever needed.)
- **dependency review** *(PRs only)* — blocks dependency changes introducing
  CRITICAL vulnerabilities or copyleft licenses.

Railway's GitHub integration deploys from `master` after these checks pass —
enable "wait for CI" in the Railway service settings (Deployments → Build
settings → check runs) so a red pipeline never reaches production.

### Vulnerability triage policy

Baseline at time of writing: **0 critical**, 10 high, 23 moderate, 5 low.
Criticals block the pipeline, full stop. High/moderate findings are triaged
manually; several are dev-only (jest/typescript-eslint chain) and do not
ship. Every security gate in `ci.yml` is CRITICAL-only — tighten them all
to HIGH (and `fail-on-severity: high` in the dependency-review job) once
the high-severity backlog is cleared.

## 5. Post-deploy verification

```bash
curl -sf https://<your-domain>/health
curl -sf https://<your-domain>/.well-known/jwks.json
```

Then run a register → verify-email → login cycle against the public API and
check `GET /admin/audit-log` (via private network / tunnel) for the
corresponding `identity.*` / `authentication.*` events.

## 6. Rollback

Railway keeps prior deployments — redeploy a previous image from the
Deployments tab. Database rollbacks are manual: `prisma migrate resolve`
+ restore, or forward-fix with a new migration (preferred).
