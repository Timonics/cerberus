import { randomBytes } from 'node:crypto';
import { Clock, DomainError } from '../../../shared/domain';
import { grantsPermission } from '../value-objects/admin-permission';

/** Recognisable prefix of admin API keys (lets secret scanners find leaks). */
export const ADMIN_API_KEY_PREFIX = 'cerb_admin_';

/**
 * An operator's API key for the admin plane.
 *
 * Plaintext format: `cerb_admin_<id as 32 hex>_<43-char base64url secret>`.
 * The id inside the token finds the row in one indexed read; the whole
 * token is checked against `keyHash` (SHA-256, constant time). The
 * plaintext is shown once at issue and never stored.
 *
 * Keys issued before this format (no prefix) are "legacy": found through
 * the HMAC `lookupToken` and an argon2 hash. They keep working until they
 * expire or are revoked.
 *
 * `permissions` lists what the key may do (see AdminPermission).
 */
export class AdminApiKey {
  private constructor(
    public readonly id: string,
    public readonly name: string,
    public readonly keyHash: string,
    public readonly lookupToken: string | null,
    public readonly permissions: ReadonlyArray<string>,
    public readonly createdAt: Date,
    public readonly createdBy: string,
    public readonly lastUsedAt: Date | null,
    public readonly expiresAt: Date,
    public readonly revokedAt: Date | null,
    public readonly notes: string | null,
  ) {}

  public static issue(params: {
    id: string;
    name: string;
    keyHash: string;
    permissions: ReadonlyArray<string>;
    createdBy: string;
    clock: Clock;
    ttlSeconds: number;
    notes?: string;
  }): AdminApiKey {
    const now = params.clock.now();
    const expiresAt = new Date(now.getTime() + params.ttlSeconds * 1000);
    if (expiresAt.getTime() <= now.getTime()) {
      throw new DomainError(
        'admin.api_key.ttl_non_positive',
        'Admin API key TTL must be positive',
      );
    }
    return new AdminApiKey(
      params.id,
      params.name.trim(),
      params.keyHash,
      null,
      [...params.permissions],
      now,
      params.createdBy.trim(),
      null,
      expiresAt,
      null,
      params.notes?.trim() ?? null,
    );
  }

  public static fromPersistence(params: {
    id: string;
    name: string;
    keyHash: string;
    lookupToken: string | null;
    permissions: ReadonlyArray<string>;
    createdAt: Date;
    createdBy: string;
    lastUsedAt: Date | null;
    expiresAt: Date;
    revokedAt: Date | null;
    notes: string | null;
  }): AdminApiKey {
    return new AdminApiKey(
      params.id,
      params.name,
      params.keyHash,
      params.lookupToken,
      [...params.permissions],
      params.createdAt,
      params.createdBy,
      params.lastUsedAt,
      params.expiresAt,
      params.revokedAt,
      params.notes,
    );
  }

  public revoke(clock: Clock): AdminApiKey {
    if (this.revokedAt !== null) return this;
    return new AdminApiKey(
      this.id,
      this.name,
      this.keyHash,
      this.lookupToken,
      this.permissions,
      this.createdAt,
      this.createdBy,
      this.lastUsedAt,
      this.expiresAt,
      clock.now(),
      this.notes,
    );
  }

  public isAliveAt(when: Date): boolean {
    if (this.revokedAt !== null) return false;
    return this.expiresAt.getTime() > when.getTime();
  }

  public grants(permission: string): boolean {
    return grantsPermission(this.permissions, permission);
  }
}

/** A new plaintext admin key for the key with id `id`. */
export function generateAdminApiKeyPlaintext(id: string): string {
  return `${ADMIN_API_KEY_PREFIX}${id.replace(/-/g, '')}_${randomBytes(32).toString('base64url')}`;
}

/**
 * The key id inside a new-format plaintext key, or null for anything else
 * (a legacy key, or garbage).
 */
export function adminApiKeyIdFrom(plaintext: string): string | null {
  const match = /^cerb_admin_([0-9a-f]{32})_[A-Za-z0-9_-]{43}$/.exec(plaintext);
  if (!match) return null;
  const hex = match[1];
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
