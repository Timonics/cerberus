import {
  ALL_ADMIN_PERMISSIONS,
  grantsPermission,
  parseAdminPermissions,
} from './admin-permission';
import {
  adminApiKeyIdFrom,
  generateAdminApiKeyPlaintext,
} from '../aggregates/admin-api-key';

describe('admin permissions', () => {
  it('grants a held permission, or anything to *', () => {
    expect(grantsPermission(['audit:read'], 'audit:read')).toBe(true);
    expect(grantsPermission(['audit:read'], 'orgs:manage')).toBe(false);
    expect(grantsPermission([ALL_ADMIN_PERMISSIONS], 'orgs:manage')).toBe(true);
    expect(grantsPermission([], 'audit:read')).toBe(false);
  });

  it('parses a valid list, trimming and de-duplicating', () => {
    expect(
      parseAdminPermissions([' audit:read', 'audit:read', 'orgs:manage']),
    ).toEqual(['audit:read', 'orgs:manage']);
    expect(parseAdminPermissions(['*'])).toEqual(['*']);
  });

  it('refuses an empty list and unknown names', () => {
    const codeOf = (fn: () => unknown): string | undefined => {
      try {
        fn();
      } catch (err) {
        return (err as { code?: string }).code;
      }
      return undefined;
    };
    expect(codeOf(() => parseAdminPermissions([]))).toBe(
      'admin.permission.required',
    );
    expect(codeOf(() => parseAdminPermissions(['root']))).toBe(
      'admin.permission.unknown',
    );
  });
});

describe('admin key format', () => {
  it('carries its key id, recoverable from the plaintext', () => {
    const id = '3f2b8c1a-9d4e-4f6a-8b7c-1e2d3c4b5a69';
    const token = generateAdminApiKeyPlaintext(id);
    expect(token).toMatch(/^cerb_admin_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$/);
    expect(adminApiKeyIdFrom(token)).toBe(id);
  });

  it('recognises nothing else as a new-format key', () => {
    expect(adminApiKeyIdFrom('legacy-key-without-prefix')).toBeNull();
    expect(adminApiKeyIdFrom('cerb_admin_short_x')).toBeNull();
    expect(adminApiKeyIdFrom(`cerb_app_${'a'.repeat(43)}`)).toBeNull();
  });
});
