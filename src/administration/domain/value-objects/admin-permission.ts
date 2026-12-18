import { DomainError } from '../../../shared/domain';

/**
 * What an admin API key may do. Every operator route requires exactly
 * one of these; a key holds a list of them (or `*` for all).
 */
export const ADMIN_PERMISSIONS = [
  /** Issue, list and revoke admin API keys. */
  'admin-keys:manage',
  /** Create organizations; assign their owners. */
  'orgs:manage',
  /** Register, list and revoke apps. */
  'apps:manage',
  /** Rotate the JWT signing key (including emergency rotation). */
  'signing-keys:rotate',
  /** Look up users. */
  'users:read',
  /** Support actions on users (force-disable MFA). */
  'users:support',
  /** Search the audit log. */
  'audit:read',
  /** Inspect dead-lettered outbox events. */
  'outbox:read',
  /** Manage the service catalog and per-org grants. */
  'services:manage',
] as const;

export type AdminPermission = (typeof ADMIN_PERMISSIONS)[number];

/** Grants every permission, present and future. */
export const ALL_ADMIN_PERMISSIONS = '*';

const KNOWN = new Set<string>([...ADMIN_PERMISSIONS, ALL_ADMIN_PERMISSIONS]);

/**
 * Validate a requested permission list: known names only, no duplicates,
 * at least one entry.
 */
export function parseAdminPermissions(raw: ReadonlyArray<string>): string[] {
  const list = [...new Set(raw.map((p) => p.trim()).filter((p) => p))];
  if (list.length === 0) {
    throw new DomainError(
      'admin.permission.required',
      'An admin API key needs at least one permission',
    );
  }
  const unknown = list.filter((p) => !KNOWN.has(p));
  if (unknown.length > 0) {
    throw new DomainError(
      'admin.permission.unknown',
      `Unknown admin permission(s): ${unknown.join(', ')}`,
      { unknown, known: [...ADMIN_PERMISSIONS, ALL_ADMIN_PERMISSIONS] },
    );
  }
  return list;
}

/** True when `held` includes `needed` (directly or through `*`). */
export function grantsPermission(
  held: ReadonlyArray<string>,
  needed: string,
): boolean {
  return held.includes(ALL_ADMIN_PERMISSIONS) || held.includes(needed);
}
