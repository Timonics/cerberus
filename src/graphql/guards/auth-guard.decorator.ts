import { UseGuards, SetMetadata } from '@nestjs/common';
import { GRAPHQL_AUTH_OPTIONS, GraphqlAuthGuard } from './graphql-auth.guard';

/**
 * What a resolver requires. Every guarded resolver must say it: there
 * is no "any valid token" option, so a new resolver can't be exposed
 * without a scope by forgetting one.
 *
 *   * `{ scopes: [...] }` — all of these scopes (same as the REST
 *     route's `@Scopes`). Add `allowMfaPending: true` only on the MFA
 *     verify resolver.
 *   * `{ requireOrgAdmin: true }` — an OWNER/ADMIN user (`org:admin`).
 */
export type GraphqlAuthOptions =
  | { scopes: ReadonlyArray<string>; allowMfaPending?: boolean }
  | { requireOrgAdmin: true };

/**
 * Decorate a resolver method to require authentication:
 *
 *   @AuthGuard({ scopes: ['auth:read'] })
 *   @Query(() => 'User')
 *   async me(@CurrentUser() user: ...) { ... }
 */
export function AuthGuard(options: GraphqlAuthOptions): MethodDecorator {
  return (target, propertyKey, descriptor) => {
    SetMetadata(GRAPHQL_AUTH_OPTIONS, options)(target, propertyKey, descriptor);
    return UseGuards(GraphqlAuthGuard)(target, propertyKey, descriptor);
  };
}
