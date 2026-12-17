/**
 * GraphqlAuthGuard contract tests.
 *
 * Pins the rules that close the GraphQL MFA bypass (the guard used to
 * accept any valid token and check no scope):
 *   1. No principal → UNAUTHENTICATED.
 *   2. An MFA-pending principal is refused unless the resolver opts in
 *      with `allowMfaPending` — even if it holds the declared scope.
 *   3. Declared scopes are all required (FORBIDDEN otherwise).
 *   4. `requireOrgAdmin` needs `org:admin` and a user (not app) principal.
 *   5. Options declaring neither scopes nor requireOrgAdmin fail closed.
 */

import {
  ExecutionContext,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { GraphqlAuthGuard } from './graphql-auth.guard';
import type { GraphqlAuthOptions } from './auth-guard.decorator';
import type { GraphqlContext } from '../graphql-context';

type Principal = NonNullable<GraphqlContext['currentUser']>;

function user(overrides: Partial<Principal> = {}): Principal {
  return {
    sub: 'user-1',
    org: 'org-1',
    role: 'MEMBER',
    scopes: ['auth:read', 'auth:write'],
    jti: 'jti-1',
    typ: 'user',
    ...overrides,
  };
}

function run(
  options: GraphqlAuthOptions | undefined,
  currentUser: Principal | undefined,
): boolean {
  const reflector = { get: () => options } as unknown as Reflector;
  const gqlContext = { currentUser } as unknown as GraphqlContext;
  const context = {
    getType: () => 'graphql',
    getHandler: () => () => undefined,
    getClass: () => Object,
    getArgs: () => [{}, {}, gqlContext, {}],
  } as unknown as ExecutionContext;
  return new GraphqlAuthGuard(reflector).canActivate(context);
}

describe('GraphqlAuthGuard', () => {
  it('rejects a request with no principal', () => {
    expect(() => run({ scopes: ['auth:read'] }, undefined)).toThrow(
      UnauthorizedException,
    );
  });

  it('admits a user holding every declared scope', () => {
    expect(run({ scopes: ['auth:read', 'auth:write'] }, user())).toBe(true);
  });

  it('refuses a user missing a declared scope', () => {
    expect(() =>
      run({ scopes: ['auth:write'] }, user({ scopes: ['auth:read'] })),
    ).toThrow(ForbiddenException);
  });

  it('refuses an MFA-pending principal on an ordinary resolver, whatever its scopes', () => {
    const pending = user({
      typ: 'mfa_pending',
      scopes: ['auth:read', 'auth:write', 'mfa:verify'],
      sid: 'session-1',
    });
    expect(() => run({ scopes: ['auth:read'] }, pending)).toThrow(
      UnauthorizedException,
    );
    expect(() => run({ requireOrgAdmin: true }, pending)).toThrow(
      UnauthorizedException,
    );
  });

  it('admits an MFA-pending principal only where the resolver opts in', () => {
    const pending = user({
      typ: 'mfa_pending',
      scopes: ['mfa:verify'],
      sid: 'session-1',
    });
    expect(
      run({ scopes: ['auth:write'], allowMfaPending: true }, pending),
    ).toBe(true);
  });

  it('requireOrgAdmin needs org:admin', () => {
    expect(() => run({ requireOrgAdmin: true }, user())).toThrow(
      ForbiddenException,
    );
    expect(
      run(
        { requireOrgAdmin: true },
        user({ role: 'OWNER', scopes: ['auth:read', 'org:admin'] }),
      ),
    ).toBe(true);
  });

  it('requireOrgAdmin refuses an app principal even with org:admin', () => {
    expect(() =>
      run(
        { requireOrgAdmin: true },
        user({ typ: 'app', scopes: ['org:admin'] }),
      ),
    ).toThrow(ForbiddenException);
  });

  it('fails closed when the resolver declares nothing', () => {
    expect(() => run(undefined, user())).toThrow(ForbiddenException);
    expect(() => run({ scopes: [] }, user())).toThrow(ForbiddenException);
  });
});
