import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Request } from 'express';
import { JwtAuthGuard } from '../../../authorization/interfaces/security/jwt-auth.guard';
import { UserPrincipal } from '../../../authorization/domain/value-objects/user-principal';
import { VerifyMfaPendingTokenUseCase } from '../../../authorization/application/use-cases/verify-mfa-pending-token.use-case';
import { DomainError } from '../../../shared/domain';

/**
 * Guard for `POST /v1/identity/mfa/verify`.
 *
 * The endpoint accepts EITHER:
 *
 *   * the MFA-pending token login returns while a second factor is
 *     owed (audience `JWT_MFA_AUDIENCE`, `typ: mfa_pending`). It may
 *     only complete the session it was minted for: the body's
 *     `sessionId` must equal the token's `sid`; OR
 *   * a full user access token with scope `auth:write`.
 *
 * No other endpoint accepts the pending token: it fails the
 * access-token audience check everywhere else.
 */
@Injectable()
export class MfaVerifyGuard implements CanActivate {
  public constructor(
    private readonly jwtAuthGuard: JwtAuthGuard,
    private readonly verifyMfaPendingToken: VerifyMfaPendingTokenUseCase,
  ) {}

  public async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context
      .switchToHttp()
      .getRequest<Request & { user?: UserPrincipal }>();

    const token = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? '')?.[1];
    if (token) {
      const pending = await this.verifyMfaPendingToken
        .execute(token)
        .catch(() => null);
      if (pending) {
        const body = req.body as { sessionId?: unknown } | undefined;
        if (body?.sessionId !== pending.sessionId) {
          throw new DomainError(
            'authorization.token.invalid',
            'This MFA token belongs to a different session',
          );
        }
        req.user = {
          userId: pending.userId,
          organizationSlug: null,
          role: null,
          scopes: ['mfa:verify'],
          expiresAt: pending.expiresAt,
        };
        return true;
      }
    }

    // Not a pending token: it must be a full user access token.
    await this.jwtAuthGuard.canActivate(context);
    const principal = req.user;
    if (!principal) {
      throw new UnauthorizedException('Authentication required');
    }
    if (!principal.scopes.includes('auth:write')) {
      throw new UnauthorizedException('Missing required scope(s): auth:write');
    }
    return true;
  }
}
