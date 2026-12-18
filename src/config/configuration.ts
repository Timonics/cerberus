import { DEV_SIGNING_KEY_ENCRYPTION_KEY } from './signing-key-encryption';

/**
 * Typed application configuration.
 *
 * Loaded once at boot by `@nestjs/config` and accessed by every component
 * via `ConfigService.get<AppConfig['key']>('key')`. The shape is the single
 * source of truth for runtime configuration; if you need a new env var,
 * add it here AND in `env.validation.ts`.
 *
 * Keys use dot-notation: `config.get('jwt.issuer')`, `config.get('database.url')`.
 */
export interface AppConfig {
  /** Node environment. */
  nodeEnv: 'development' | 'test' | 'production';

  /** HTTP port for the public API. */
  port: number;

  /** HTTP port for the admin API (separate surface, IP-allowlisted). */
  adminPort: number;

  /** Log level for Pino. */
  logLevel: 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace';

  /** JWT signing parameters. */
  /** V1.5: server-side HMAC secret for email-verification & password-reset
   * tokens. Rotating this invalidates all outstanding tokens (intentional
   * fail-secure — same pattern as JWT signing keys). 32+ chars required. */
  tokenSecret: string;
  /**
   * Master key for AES-256-GCM encryption of TOTP secrets at rest
   * (audit H-5a). Rotating it invalidates every stored MFA secret —
   * users must re-enroll (intentional fail-secure). 32+ chars required;
   * production must set it explicitly (Joi validation rejects the dev
   * default when NODE_ENV=production).
   */
  mfaSecretKey: string;
  jwt: {
    issuer: string;
    audienceDefault: string;
    /**
     * Audience of the MFA-pending login token. Deliberately different
     * from `audienceDefault`, so every verifier configured for normal
     * access tokens (Cerberus's own guards, `@timonics/auth-guard`,
     * resource servers) rejects a pending token outright.
     */
    mfaAudience: string;
    /** Access-token TTL in seconds (default: 15 minutes). */
    accessTokenTtl: number;
    /** Refresh-token TTL in seconds (default: 30 days). */
    refreshTokenTtl: number;
  };

  /**
   * 2026-10-19 audit fix C1: MFA-pending login tokens. When a user with
   * MFA enabled completes only the first factor, login returns an
   * `mfaToken` (JWT, scope `mfa:verify`) instead of a refresh token.
   * This is the TTL of that pending token in seconds.
   */
  /** JWT signing-key lifecycle (see SigningKeyLifecycleService). */
  signingKeys: {
    /**
     * Key-encryption key for private signing keys at rest: base64 of 32
     * random bytes (`openssl rand -base64 32`).
     */
    encryptionKey: string;
    /**
     * The previous encryption key, set only while changing
     * `encryptionKey`: keys sealed under it still open, and are re-sealed
     * under the new one at boot.
     */
    previousEncryptionKey: string | null;
    /** Rotate the signing key every N days; 0 turns scheduled rotation off. */
    rotationIntervalDays: number;
    /**
     * How long a new key sits in the JWKS before it signs anything, so
     * verifiers with a cached JWKS already know it. Never less than
     * `jwksMaxAgeSeconds`.
     */
    prepublishSeconds: number;
    /** `Cache-Control: max-age` of the JWKS response. */
    jwksMaxAgeSeconds: number;
  };

  mfa: {
    /** MFA-pending token TTL in seconds (default: 600 = 10 minutes). */
    pendingTokenTtlSeconds: number;
  };

  database: {
    url: string;
  };

  redis: {
    url: string;
  };

  admin: {
    /**
     * V1.5: secret used as the HMAC key when computing the admin-key
     * lookup token. Generate via `openssl rand -hex 32`. Same secret
     * across all app instances — rotating it invalidates ALL admin
     * keys at once (intentional fail-secure).
     */
    lookupSecret: string;
    /** CIDR-allowlist of IPs that may reach the admin surface. Empty = deny all. */
    ipAllowlist: string[];
  };

  email: {
    transport: 'log' | 'smtp' | 'sendgrid';
    from: string;
    /**
     * Public base URL used to build email verification + password
     * reset links. Defaults to `http://localhost:3000` in dev. In
     * production, set to the externally-reachable URL (e.g.
     * `https://auth.example.com`).
     */
    publicUrl: string;
    smtp: {
      host: string;
      port: number;
      user: string;
      password: string;
      secure: boolean;
    };
    sendgrid: {
      apiKey: string;
    };
  };

  rateLimit: {
    /** Sliding-window TTL in seconds. */
    ttl: number;
    /** Max requests per window per key. */
    max: number;
    /**
     * Per-email limit. Distinct from `max` (which is the per-IP
     * default) — an attacker rotating IPs but targeting one
     * account would never trip the per-IP bucket, so we add a
     * second bucket keyed on the request body's email field.
     * Set to 0 to disable the per-email bucket entirely (NOT
     * recommended — closes a real brute-force gap from V1.4).
     */
    perEmailMax: number;
  };

  /**
   * V1.5 HTTP hardening: explicit limits for body size and request
   * timeout. Without these, a malicious client can POST arbitrary
   * payloads or hold a connection open indefinitely.
   */
  http: {
    /**
     * Max accepted JSON body size, as a raw byte count.
     * Default: 100 KiB. The largest legitimate request is the JWKS
     * payload (a few KB); 100 KiB is comfortable headroom.
     */
    bodyLimitBytes: number;
    /**
     * Hard timeout for receiving the request headers + body. If a
     * client can't send the full request in this time, the
     * connection is closed.
     */
    requestTimeoutMs: number;
    /**
     * Hard timeout for sending the response. If a handler takes
     * longer than this, the response is closed.
     */
    responseTimeoutMs: number;
    /**
     * V1.7 audit fix #12: number of trusted reverse-proxy hops
     * ahead of this process. Express's `app.set('trust proxy', n)`
     * uses this to populate `req.ip` from the X-Forwarded-For
     * header instead of the socket address. Default 1 (works for
     * AWS ALB / nginx / Cloudflare). Set to 0 to disable (direct
     * connections only).
     *
     * PUBLIC listener only — the admin listener reads
     * `adminTrustProxyHops` below (audit 2026-10-19 H-11).
     */
    trustProxyHops: number;
    /**
     * Audit 2026-10-19 H-11: trusted proxy hops for the ADMIN
     * listener, separate from the public one. Defaults to 0 —
     * the admin port must not honor X-Forwarded-For unless the
     * operator explicitly configures the number of hops in front
     * of it (a default of 1 lets any directly-reachable client
     * spoof `X-Forwarded-For: 127.0.0.1` past the IP allowlist).
     */
    adminTrustProxyHops: number;
  };

  /**
   * V1.5 retention policy — how long to keep expired/revoked rows
   * before the cleanup cron deletes them. Each table has its own
   * TTL; see the audit at docs/audits/<date>-current-state.md for
   * the rationale per table. Set any value to 0 to disable cleanup
   * for that table (rows live forever).
   */
  cleanup: {
    /** Cron expression. Default: `0 * * * *` (top of every hour). */
    schedule: string;
    /** Email verifications: delete when `expiresAt < now()`. */
    emailVerificationTtlHours: number;
    /** Password resets: delete when `expiresAt < now()`. */
    passwordResetTtlHours: number;
    /** Invitations: delete when `expiresAt < now() - ttl`. */
    invitationTtlDays: number;
    /** Sessions: delete when `revokedAt < now() - ttl`. */
    sessionTtlDays: number;
    /** App API keys: delete when `revokedAt < now() - ttl`. */
    appKeyTtlDays: number;
    /** Admin API keys: delete when `revokedAt < now() - ttl`. */
    adminKeyTtlDays: number;
    /** Signing keys: delete when `status=RETIRED AND expiresAt < now() - ttl`. */
    signingKeyTtlDays: number;
    /** Recovery codes: delete when `usedAt < now() - ttl`. */
    recoveryCodeTtlDays: number;
    /** Outbox events: delete when `processedAt < now() - ttl`. Dead-lettered rows (stuck pending with exhausted attempts) are purged on `createdAt < now() - ttl` as well. */
    outboxTtlDays: number;
    /**
     * V1.7 audit fix #38: audit_logs retention. IP addresses are
     * PII under GDPR; default 90 days matches common SOC2 + ISO
     * 27001 event-log retention windows. Set to 0 to disable.
     */
    auditLogTtlDays: number;
  };

  graphql: {
    /** Enable GraphQL introspection (SDL schema). */
    introspectionEnabled: boolean;
    /** Enable the GraphQL Playground (dev only). */
    playgroundEnabled: boolean;
  };
  /**
   * V1.7: security primitives (password hashing cost, etc.).
   * env-tunable so prod can dial up the work factor without a
   * code change. Argon2 hashes are self-describing — old hashes
   * still verify even when the live process mints new ones with
   * a higher cost.
   */
  security: {
    /** argon2id memory cost in KiB. Default 65536 (64 MiB). */
    argon2MemoryCost: number;
    /** argon2id time cost (iterations). Default 3. */
    argon2TimeCost: number;
    /** argon2id parallelism. Default 1 (single-threaded). */
    argon2Parallelism: number;
    /**
     * V1.7: when true, self-service endpoints like
     * `POST /v1/apps` (register) require a valid admin API key
     * in the `Authorization: Bearer *** header, regardless
     * of NODE_ENV. Default false — but ProductionAdminGuard
     * also forces this on when `NODE_ENV=production`.
     */
    requireAdminForRegistration: boolean;
  };
}

/**
 * Configuration factory.
 *
 * Reads `process.env` directly — this function runs once at boot. Validation
 * (via Joi, in `env.validation.ts`) has already rejected invalid input by the
 * time this runs.
 */
export const configuration = (): AppConfig => {
  /** Parse a comma-separated env var into a string array. */
  const splitCsv = (value: string | undefined): string[] =>
    (value ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  return {
    nodeEnv: (process.env.NODE_ENV as AppConfig['nodeEnv']) ?? 'development',
    port: Number(process.env.PORT ?? 3000),
    adminPort: Number(process.env.ADMIN_PORT ?? 3001),
    logLevel: (process.env.LOG_LEVEL as AppConfig['logLevel']) ?? 'info',

    tokenSecret:
      process.env.TOKEN_SECRET ??
      // Fail-secure default for dev. In production, the Joi validator
      // requires an explicit value (32+ chars).
      'dev-only-insecure-default-please-override-32chars',
    mfaSecretKey:
      process.env.MFA_SECRET_KEY ??
      // Fail-secure default for dev (distinct from TOKEN_SECRET so the
      // two keys are not correlated). In production, the Joi validator
      // requires an explicit value (32+ chars).
      'dev-only-mfa-secret-key-please-override-32chars',
    jwt: {
      issuer: process.env.JWT_ISSUER ?? 'cerberus',
      audienceDefault: process.env.JWT_AUDIENCE_DEFAULT ?? 'cerberus-clients',
      mfaAudience: process.env.JWT_MFA_AUDIENCE ?? 'cerberus-mfa',
      accessTokenTtl: Number(process.env.ACCESS_TOKEN_TTL ?? 900),
      refreshTokenTtl: Number(process.env.REFRESH_TOKEN_TTL ?? 2_592_000),
    },

    signingKeys: {
      encryptionKey:
        process.env.SIGNING_KEY_ENCRYPTION_KEY ??
        DEV_SIGNING_KEY_ENCRYPTION_KEY,
      previousEncryptionKey:
        process.env.SIGNING_KEY_ENCRYPTION_KEY_PREVIOUS || null,
      rotationIntervalDays: Number(process.env.SIGNING_KEY_ROTATION_DAYS ?? 30),
      prepublishSeconds: Number(
        process.env.SIGNING_KEY_PREPUBLISH_SECONDS ?? 3600,
      ),
      jwksMaxAgeSeconds: Number(process.env.JWKS_MAX_AGE_SECONDS ?? 300),
    },

    mfa: {
      // 2026-10-19 audit fix C1: TTL of the mfaToken issued at login
      // when the user still owes a second factor. 10 minutes is enough
      // for a user to open their authenticator app; short enough that a
      // leaked pending token expires quickly.
      pendingTokenTtlSeconds: Number(process.env.MFA_PENDING_TOKEN_TTL ?? 600),
    },

    database: {
      url:
        process.env.DATABASE_URL ??
        'postgresql://cerberus:cerberus@localhost:5432/cerberus',
    },

    redis: {
      url: process.env.REDIS_URL ?? 'redis://localhost:6379',
    },

    admin: {
      lookupSecret:
        process.env.ADMIN_LOOKUP_SECRET ??
        // Dev default — the SAME 32-char string the Joi schema in
        // env.validation.ts uses (a divergent shorter fallback used
        // to live here; audit 2026-10-19 config LOWs). Joi runs
        // before this factory and rejects this default (plus any
        // other value, if unset) when NODE_ENV=production, so this
        // line is unreachable in a validated production boot.
        'dev-only-insecure-default-please-override-32chars',
      ipAllowlist: splitCsv(process.env.ADMIN_IP_ALLOWLIST),
    },

    email: {
      transport:
        (process.env.EMAIL_TRANSPORT as AppConfig['email']['transport']) ??
        'log',
      from: process.env.EMAIL_FROM ?? 'Cerberus <no-reply@cerberus.local>',
      publicUrl: process.env.EMAIL_PUBLIC_URL ?? 'http://localhost:3000',
      smtp: {
        host: process.env.SMTP_HOST ?? 'localhost',
        port: Number(process.env.SMTP_PORT ?? 1025),
        user: process.env.SMTP_USER ?? '',
        password: process.env.SMTP_PASSWORD ?? '',
        secure: (process.env.SMTP_SECURE ?? 'false').toLowerCase() === 'true',
      },
      sendgrid: {
        apiKey: process.env.SENDGRID_API_KEY ?? '',
      },
    },

    rateLimit: {
      ttl: Number(process.env.RATE_LIMIT_TTL ?? 60),
      max: Number(process.env.RATE_LIMIT_MAX ?? 60),
      // Per-email bucket. Default 10/min — half the per-IP default
      // (20/min on login). Set RATE_LIMIT_PER_EMAIL_MAX=0 to
      // disable (only do this in tests).
      perEmailMax: Number(process.env.RATE_LIMIT_PER_EMAIL_MAX ?? 10),
    },

    // V1.7: argon2id cost factors. Defaults match the pre-V1.7
    // hard-coded values; prod can dial up the work factor
    // without a code change.
    security: {
      argon2MemoryCost: Number(process.env.ARGON2_MEMORY_COST ?? 65_536),
      argon2TimeCost: Number(process.env.ARGON2_TIME_COST ?? 3),
      argon2Parallelism: Number(process.env.ARGON2_PARALLELISM ?? 1),
      // Forced on in NODE_ENV=production via ProductionAdminGuard;
      // set to true to also force it on in dev/staging.
      requireAdminForRegistration:
        (process.env.REQUIRE_ADMIN_FOR_REGISTRATION ?? 'false') === 'true',
    },

    http: {
      bodyLimitBytes: Number(process.env.HTTP_BODY_LIMIT_BYTES ?? 102_400), // 100 KiB
      // 30s request timeout — generous for slow clients but not
      // long enough for an attacker to keep a connection open.
      requestTimeoutMs: Number(process.env.HTTP_REQUEST_TIMEOUT_MS ?? 30_000),
      // 30s response timeout — handlers that take longer than this
      // are pathological and should fail loud, not hang.
      responseTimeoutMs: Number(process.env.HTTP_RESPONSE_TIMEOUT_MS ?? 30_000),
      // V1.7 audit fix #12 — public listener only (default 1).
      trustProxyHops: Number(process.env.TRUST_PROXY_HOPS ?? 1),
      // Audit 2026-10-19 H-11 — admin listener is separate and
      // defaults to 0 (never trust XFF on the admin port unless
      // the operator explicitly configures hops).
      adminTrustProxyHops: Number(process.env.ADMIN_TRUST_PROXY_HOPS ?? 0),
    },

    cleanup: {
      // Default: top of every hour. Tests + dev can override to a
      // less common schedule (e.g. nightly). Setting
      // CLEANUP_SCHEDULE='' disables the cron entirely.
      schedule: process.env.CLEANUP_SCHEDULE ?? '0 * * * *',
      // 0 = delete expired rows immediately; positive = keep them
      // around for an additional grace window before deletion.
      emailVerificationTtlHours: Number(
        process.env.CLEANUP_EMAIL_VERIFICATION_TTL_HOURS ?? 0,
      ),
      passwordResetTtlHours: Number(
        process.env.CLEANUP_PASSWORD_RESET_TTL_HOURS ?? 0,
      ),
      invitationTtlDays: Number(process.env.CLEANUP_INVITATION_TTL_DAYS ?? 30),
      sessionTtlDays: Number(process.env.CLEANUP_SESSION_TTL_DAYS ?? 30),
      appKeyTtlDays: Number(process.env.CLEANUP_APP_KEY_TTL_DAYS ?? 90),
      adminKeyTtlDays: Number(process.env.CLEANUP_ADMIN_KEY_TTL_DAYS ?? 90),
      signingKeyTtlDays: Number(process.env.CLEANUP_SIGNING_KEY_TTL_DAYS ?? 7),
      recoveryCodeTtlDays: Number(
        process.env.CLEANUP_RECOVERY_CODE_TTL_DAYS ?? 90,
      ),
      outboxTtlDays: Number(process.env.CLEANUP_OUTBOX_TTL_DAYS ?? 7),
      // V1.7 audit fix #38
      auditLogTtlDays: Number(process.env.CLEANUP_AUDIT_LOG_TTL_DAYS ?? 90),
    },

    graphql: {
      // The environment-dependent DEFAULTS live in env.validation.ts
      // (cross-field `when` on NODE_ENV: false in production, true
      // otherwise) — not here. By the time this factory runs, Joi has
      // already assigned the resolved default into process.env, so
      // this reads the validated value; an explicit operator override
      // in either direction is honored.
      introspectionEnabled:
        (process.env.GRAPHQL_INTROSPECTION ?? 'true').toLowerCase() === 'true',
      playgroundEnabled:
        (process.env.GRAPHQL_PLAYGROUND ?? 'true').toLowerCase() === 'true',
    },
  };
};
