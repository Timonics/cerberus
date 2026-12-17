import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DomainError } from '../../../shared/domain/errors/domain-error';
import { JwtSignerService } from '../../infrastructure/crypto/jwt-signer.service';
import { AppConfig } from '../../../config/configuration';
import { MFA_PENDING_TOKEN_TYPE } from '../../domain/value-objects/token-types';

export interface MfaPendingPrincipal {
  userId: string;
  /** The session this token may complete — and no other. */
  sessionId: string;
  expiresAt: Date;
}

/**
 * Verify an MFA-pending token (see `MintMfaPendingTokenUseCase`).
 *
 * The token is checked against the MFA audience, never the access-token
 * audience, and must carry `typ: mfa_pending`, a subject and a session
 * id. Any failure is `authorization.token.invalid`.
 */
@Injectable()
export class VerifyMfaPendingTokenUseCase {
  public constructor(
    private readonly jwtSigner: JwtSignerService,
    private readonly configService: ConfigService,
  ) {}

  public async execute(token: string): Promise<MfaPendingPrincipal> {
    const issuer =
      this.configService.getOrThrow<AppConfig['jwt']['issuer']>('jwt.issuer');
    const audience =
      this.configService.getOrThrow<AppConfig['jwt']['mfaAudience']>(
        'jwt.mfaAudience',
      );

    let payload;
    try {
      payload = await this.jwtSigner.verifyAccessToken({
        token,
        issuer,
        audience,
      });
    } catch {
      throw invalid();
    }

    if (
      payload.typ !== MFA_PENDING_TOKEN_TYPE ||
      typeof payload.sub !== 'string' ||
      payload.sub.length === 0 ||
      typeof payload.sid !== 'string' ||
      payload.sid.length === 0 ||
      typeof payload.exp !== 'number'
    ) {
      throw invalid();
    }
    return {
      userId: payload.sub,
      sessionId: payload.sid,
      expiresAt: new Date(payload.exp * 1000),
    };
  }
}

function invalid(): DomainError {
  return new DomainError(
    'authorization.token.invalid',
    'MFA token is invalid or expired',
  );
}
