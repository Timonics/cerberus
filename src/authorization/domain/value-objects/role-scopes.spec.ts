import { CONTENT_SCOPES, scopesForRole } from './role-scopes';

const values = (role: Parameters<typeof scopesForRole>[0]): string[] =>
  scopesForRole(role).map((s) => s.value);

describe('scopesForRole', () => {
  it('gives a user with no membership only auth:read', () => {
    expect(values(null)).toEqual(['auth:read']);
  });

  it('lets every member of an org write its content', () => {
    expect(values('MEMBER')).toEqual([
      'auth:read',
      'auth:write',
      'content:write',
    ]);
    expect(CONTENT_SCOPES).toEqual(['content:write']);
  });

  it('keeps org:admin and introspect:read for ADMIN/OWNER only', () => {
    for (const role of ['ADMIN', 'OWNER'] as const) {
      expect(values(role)).toEqual([
        'auth:read',
        'auth:write',
        'content:write',
        'org:admin',
        'introspect:read',
      ]);
    }
    expect(values('MEMBER')).not.toContain('org:admin');
    expect(values('MEMBER')).not.toContain('introspect:read');
  });
});
