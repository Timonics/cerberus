import { Clock, DomainError } from '../../../shared/domain';

/**
 * Where a signing key is in its life:
 *
 *   NEXT    — generated ahead of a scheduled rotation and published in the
 *             JWKS, so verifiers with a cached JWKS already know it before
 *             the first token it signs reaches them. Signs nothing.
 *   ACTIVE  — signs every new token. At most one at a time.
 *   RETIRED — signs nothing; verifies tokens it signed until `expiresAt`,
 *             then leaves the JWKS and is eventually deleted.
 */
export type SigningKeyStatus = 'NEXT' | 'ACTIVE' | 'RETIRED';

/**
 * One RSA signing key pair (RS256).
 *
 * The private key is held SEALED (see `PrivateKeyCipher`): this aggregate
 * never sees it in clear. `kid` is the key identifier in the JWT header
 * and the JWKS.
 *
 * Invariants:
 *   * ACTIVE has `activatedAt`; RETIRED has `retiredAt` and `expiresAt`.
 *   * NEXT and ACTIVE have no `expiresAt` (they verify until retired).
 *   * Transitions only go NEXT → ACTIVE → RETIRED (a NEXT key may also be
 *     discarded straight to RETIRED by an emergency rotation).
 */
export class SigningKey {
  private constructor(
    public readonly id: string,
    public readonly kid: string,
    public readonly algorithm: string,
    public readonly sealedPrivateKey: string,
    public readonly publicPem: string,
    public readonly createdAt: Date,
    public readonly status: SigningKeyStatus,
    public readonly activatedAt: Date | null,
    public readonly retiredAt: Date | null,
    public readonly expiresAt: Date | null,
  ) {}

  /** A freshly generated key, published but not yet signing. */
  public static createNext(params: {
    id: string;
    kid: string;
    algorithm: string;
    sealedPrivateKey: string;
    publicPem: string;
    clock: Clock;
  }): SigningKey {
    assertPublicKeyFormat(params.publicPem);
    return new SigningKey(
      params.id,
      params.kid,
      params.algorithm,
      params.sealedPrivateKey,
      params.publicPem,
      params.clock.now(),
      'NEXT',
      null,
      null,
      null,
    );
  }

  public static fromPersistence(params: {
    id: string;
    kid: string;
    algorithm: string;
    sealedPrivateKey: string;
    publicPem: string;
    createdAt: Date;
    status: SigningKeyStatus;
    activatedAt: Date | null;
    retiredAt: Date | null;
    expiresAt: Date | null;
  }): SigningKey {
    return new SigningKey(
      params.id,
      params.kid,
      params.algorithm,
      params.sealedPrivateKey,
      params.publicPem,
      params.createdAt,
      params.status,
      params.activatedAt,
      params.retiredAt,
      params.expiresAt,
    );
  }

  /** NEXT → ACTIVE: start signing. */
  public activate(clock: Clock): SigningKey {
    if (this.status !== 'NEXT') {
      throw new DomainError(
        'domain.invariant_violation',
        `Only a NEXT signing key can be activated (kid=${this.kid} is ${this.status})`,
      );
    }
    return this.with({ status: 'ACTIVE', activatedAt: clock.now() });
  }

  /**
   * Stop signing; keep verifying until every token this key signed has
   * expired (`longestTokenTtlSeconds` + clock skew).
   */
  public retire(clock: Clock, longestTokenTtlSeconds: number): SigningKey {
    if (this.status === 'RETIRED') return this;
    const now = clock.now();
    return this.with({
      status: 'RETIRED',
      retiredAt: now,
      expiresAt: retiredKeyExpiresAt(now, longestTokenTtlSeconds),
    });
  }

  /**
   * Compromised: stop signing AND verifying now. Every token this key
   * signed stops verifying (within the verifier cache's lifetime) and the
   * key leaves the JWKS.
   */
  public expireNow(clock: Clock): SigningKey {
    const now = clock.now();
    return this.with({
      status: 'RETIRED',
      retiredAt: this.retiredAt ?? now,
      expiresAt: now,
    });
  }

  public canSign(): boolean {
    return this.status === 'ACTIVE';
  }

  /**
   * Published in the JWKS and accepted for verification at `when`:
   * NEXT and ACTIVE always, RETIRED until `expiresAt`.
   */
  public canVerifyAt(when: Date): boolean {
    return this.expiresAt === null || this.expiresAt.getTime() > when.getTime();
  }

  private with(
    changes: Partial<
      Pick<SigningKey, 'status' | 'activatedAt' | 'retiredAt' | 'expiresAt'>
    >,
  ): SigningKey {
    return new SigningKey(
      this.id,
      this.kid,
      this.algorithm,
      this.sealedPrivateKey,
      this.publicPem,
      this.createdAt,
      changes.status ?? this.status,
      changes.activatedAt !== undefined
        ? changes.activatedAt
        : this.activatedAt,
      changes.retiredAt !== undefined ? changes.retiredAt : this.retiredAt,
      changes.expiresAt !== undefined ? changes.expiresAt : this.expiresAt,
    );
  }

  /** The same key with its private key re-sealed (encryption-key change). */
  public withSealedPrivateKey(sealedPrivateKey: string): SigningKey {
    return new SigningKey(
      this.id,
      this.kid,
      this.algorithm,
      sealedPrivateKey,
      this.publicPem,
      this.createdAt,
      this.status,
      this.activatedAt,
      this.retiredAt,
      this.expiresAt,
    );
  }
}

/** Allowance for clocks of verifiers that run slightly behind ours. */
export const VERIFICATION_CLOCK_SKEW_SECONDS = 5 * 60;

/**
 * When a key retired at `retiredAt` stops verifying.
 *
 * The retired key signs nothing new, so the last token it signed
 * expires at most `longestTokenTtlSeconds` later. Past that (plus clock
 * skew) the key can only verify tokens that should already be dead, so
 * it is dropped from the JWKS and refused for verification — which also
 * bounds how long a leaked retired key is useful.
 */
export function retiredKeyExpiresAt(
  retiredAt: Date,
  longestTokenTtlSeconds: number,
): Date {
  return new Date(
    retiredAt.getTime() +
      (longestTokenTtlSeconds + VERIFICATION_CLOCK_SKEW_SECONDS) * 1000,
  );
}

function assertPublicKeyFormat(publicPem: string): void {
  if (!publicPem.includes('BEGIN PUBLIC KEY')) {
    throw new DomainError(
      'domain.invariant_violation',
      'publicPem is not a valid PEM-encoded public key',
    );
  }
}
