import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  DomainError,
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { AppConfig } from '../../../config/configuration';
import { JwtSignerService } from '../../../authorization/infrastructure/crypto/jwt-signer.service';
import {
  SIGNING_KEY_REPOSITORY,
  SigningKeyRepository,
} from '../../../authorization/domain/ports/signing-key.repository.port';
import { MFA_PENDING_TOKEN_TYPE } from '../../../authorization/domain/value-objects/token-types';

export interface MintMfaPendingTokenInput {
  /** The user who completed the first factor. */
  userId: string;
  /** The session awaiting MFA verification. */
  sessionId: string;
}

/**
 * Mint the MFA-pending JWT returned by `POST /v1/auth/login` when the
 * user has MFA enabled but has not (or not yet) supplied the second
 * factor.
 *
 * 2026-10-19 audit fix C1: closing the MFA bypass requires a scoped
 * credential the pending user can present to
 * `POST /v1/identity/mfa/verify` (which is JWT-gated). The token:
 *
 *   * is signed by the same `JwtSignerService` as access tokens
 *     (RS256, current signing key);
 *   * is minted for `JWT_MFA_AUDIENCE` with `typ: mfa_pending`, so
 *     every verifier of normal access tokens (our guards, auth-guard,
 *     resource servers) rejects it on the audience alone;
 *   * carries `scope: 'mfa:verify'`;
 *   * carries `sub` = userId and `sid` = sessionId so the verify
 *     endpoint can bind the challenge to the pending session;
 *   * lives for `MFA_PENDING_TOKEN_TTL` seconds (default 600).
 *
 * It is NOT a refresh token: it cannot be exchanged at /v1/auth/refresh
 * and no refresh token is issued until MFA verification completes.
 */
@Injectable()
export class MintMfaPendingTokenUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(SIGNING_KEY_REPOSITORY)
    private readonly keyRepo: SigningKeyRepository,
    private readonly jwtSigner: JwtSignerService,
    private readonly configService: ConfigService,
  ) {}

  public async execute(input: MintMfaPendingTokenInput): Promise<string> {
    const ttlSeconds = this.configService.getOrThrow<
      AppConfig['mfa']['pendingTokenTtlSeconds']
    >('mfa.pendingTokenTtlSeconds');
    const issuer =
      this.configService.getOrThrow<AppConfig['jwt']['issuer']>('jwt.issuer');
    // Its own audience: verifiers of normal access tokens (our guards,
    // auth-guard, resource servers) reject it on `aud` alone.
    const audience =
      this.configService.getOrThrow<AppConfig['jwt']['mfaAudience']>(
        'jwt.mfaAudience',
      );

    return this.txRunner.run<string>(async (tx: Tx) => {
      const key = await this.keyRepo.getCurrent(tx);
      if (!key.canSign()) {
        throw new DomainError(
          'authorization.token.invalid',
          'No active signing key available',
        );
      }
      return this.jwtSigner.sign({
        payload: {
          // Not a user access token: only the MFA verify endpoints
          // accept it, and only for the session in `sid`.
          typ: MFA_PENDING_TOKEN_TYPE,
          sub: input.userId,
          sid: input.sessionId,
          scope: 'mfa:verify',
        },
        privatePem: key.privatePem,
        kid: key.kid,
        issuer,
        audience,
        ttlSeconds,
      });
    });
  }
}
