import {
  APP_SCOPES,
  assertAppScopes,
  filterAppScopes,
  isAppScope,
} from './app-scope';

describe('app scope registry', () => {
  it('lets an app hold content:write (service writing its own org content)', () => {
    expect(APP_SCOPES).toContain('content:write');
    expect(isAppScope('content:write')).toBe(true);
    expect(assertAppScopes('app:read, content:write')).toEqual([
      'app:read',
      'content:write',
    ]);
  });

  it('still keeps user-only scopes out of app tokens', () => {
    for (const scope of [
      'org:admin',
      'introspect:read',
      'auth:read',
      'auth:write',
    ]) {
      expect(isAppScope(scope)).toBe(false);
    }
    expect(filterAppScopes(['content:write', 'org:admin'])).toEqual([
      'content:write',
    ]);
    expect(() => assertAppScopes('content:write,org:admin')).toThrow(
      /Unknown app scope/,
    );
  });
});
