import { Injectable } from '@nestjs/common';
import { RefreshSessionUseCase } from '../../../authentication/application/use-cases/refresh-session.use-case';
import { IssueAccessTokenUseCase } from './issue-access-token.use-case';

export interface RefreshTokenGrantInput {
  refreshToken: string;
  /**
   * Slug of the org the calling app is bound to, when the request
   * carries app credentials. The session must belong to that org, and
   * the new access token is scoped to it.
   */
  organizationSlug?: string | null;
}

export interface RefreshTokenGrantResult {
  accessToken: string;
  expiresIn: number;
  /** The NEW refresh token. The presented one is spent. */
  refreshToken: string;
  scopes: ReadonlyArray<string>;
}

/**
 * OAuth2 `grant_type=refresh_token` (RFC 6749 §6).
 *
 * Exactly the same as `POST /v1/auth/refresh`: the refresh token is
 * rotated, a replayed old token trips reuse detection, and a session
 * whose MFA is still pending is refused (`authentication.mfa.required`).
 * Both transports share `RefreshSessionUseCase`, so they can't drift
 * apart again — this grant used to hand the same refresh token back
 * unchanged and skip reuse detection entirely.
 */
@Injectable()
export class RefreshTokenGrantUseCase {
  public constructor(
    private readonly refreshSessionUc: RefreshSessionUseCase,
    private readonly issueAccessTokenUc: IssueAccessTokenUseCase,
  ) {}

  public async execute(
    input: RefreshTokenGrantInput,
  ): Promise<RefreshTokenGrantResult> {
    const refreshed = await this.refreshSessionUc.execute({
      refreshToken: input.refreshToken,
      appDefaultOrgSlug: input.organizationSlug ?? null,
    });
    const issued = await this.issueAccessTokenUc.execute({
      userId: refreshed.userId,
      organizationSlug: input.organizationSlug ?? null,
    });
    return {
      accessToken: issued.accessToken,
      expiresIn: issued.expiresIn,
      refreshToken: refreshed.refreshToken,
      scopes: issued.scopes,
    };
  }
}
