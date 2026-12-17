import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import { GqlExecutionContext } from '@nestjs/graphql';
import { Reflector } from '@nestjs/core';
import { GraphqlContext } from '../graphql-context';
import {
  APP_TOKEN_TYPE,
  MFA_PENDING_TOKEN_TYPE,
} from '../../authorization/domain/value-objects/token-types';
import type { GraphqlAuthOptions } from './auth-guard.decorator';

export const GRAPHQL_AUTH_OPTIONS = 'graphql-auth-options';

/**
 * GraphQL auth guard — the GraphQL counterpart of `JwtAuthGuard` +
 * `ScopesGuard`, applying the same rules as the REST surface:
 *
 *   * a valid user access token is required;
 *   * the resolver's declared `scopes` must all be held (REST parity:
 *     the same operation needs the same scope on both transports);
 *   * `requireOrgAdmin` additionally requires `org:admin` and a user
 *     (not app) principal;
 *   * an MFA-pending token is refused unless the resolver opts in with
 *     `allowMfaPending` (only `verifyMfa` does). Such a resolver must
 *     itself check the token's `sid` against the session it acts on.
 *
 * A resolver whose options declare neither `scopes` nor
 * `requireOrgAdmin` is a programming error and is refused (fail closed).
 *
 * Error mapping: missing / invalid token → `UNAUTHENTICATED`;
 * missing scope → `FORBIDDEN`.
 */
@Injectable()
export class GraphqlAuthGuard implements CanActivate {
  public constructor(private readonly reflector: Reflector) {}

  public canActivate(context: ExecutionContext): boolean {
    const options = this.reflector.get<GraphqlAuthOptions | undefined>(
      GRAPHQL_AUTH_OPTIONS,
      context.getHandler(),
    );
    const ctx =
      GqlExecutionContext.create(context).getContext<GraphqlContext>();
    const user = ctx.currentUser;
    if (!user) {
      throw new UnauthorizedException('Authentication required');
    }

    if (user.typ === MFA_PENDING_TOKEN_TYPE) {
      if (options && 'allowMfaPending' in options && options.allowMfaPending) {
        return true;
      }
      throw new UnauthorizedException('MFA verification required');
    }

    if (options && 'requireOrgAdmin' in options && options.requireOrgAdmin) {
      if (user.typ === APP_TOKEN_TYPE) {
        throw new ForbiddenException('User principal required');
      }
      if (!user.scopes.includes('org:admin')) {
        throw new ForbiddenException('org:admin scope required');
      }
      return true;
    }

    if (!options || !('scopes' in options) || options.scopes.length === 0) {
      throw new ForbiddenException('Operation declares no required scope');
    }
    const missing = options.scopes.filter((s) => !user.scopes.includes(s));
    if (missing.length > 0) {
      throw new ForbiddenException(
        `Missing required scope(s): ${missing.join(', ')}`,
      );
    }
    return true;
  }
}
