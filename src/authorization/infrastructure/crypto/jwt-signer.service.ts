import {
  SignJWT,
  importPKCS8,
  importSPKI,
  jwtVerify,
  decodeProtectedHeader,
  JWTPayload,
  KeyLike,
} from 'jose';
import { Inject, Injectable } from '@nestjs/common';
import {
  DomainError,
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { SigningKey } from '../../domain/aggregates/signing-key';
import {
  SIGNING_KEY_REPOSITORY,
  SigningKeyRepository,
} from '../../domain/ports/signing-key.repository.port';
import {
  PRIVATE_KEY_CIPHER,
  PrivateKeyCipher,
} from '../../domain/ports/private-key-cipher.port';

/**
 * How long a verification key stays cached before its row is re-read.
 * Bounds how long another process keeps accepting a key after an
 * emergency rotation expired it.
 */
const VERIFY_CACHE_TTL_MS = 60_000;

/**
 * JWT signing and verification (RS256 only).
 *
 *   * Signing always uses the ACTIVE key, read in the caller's
 *     transaction. Its private key is opened (decrypted) once per kid and
 *     the imported key cached in memory.
 *   * Verification picks the key by the token's `kid`, using the PUBLIC
 *     key, and refuses keys past `expiresAt`. Entries are re-read from the
 *     database every minute so an expiry set by another process applies.
 *
 * Key lifecycle (creation, rotation) lives in `SigningKeyLifecycleService`.
 */
@Injectable()
export class JwtSignerService {
  private readonly signingKeys = new Map<string, KeyLike>();
  private readonly verifyingKeys = new Map<
    string,
    { key: KeyLike; expiresAt: Date | null; loadedAt: number }
  >();

  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(SIGNING_KEY_REPOSITORY)
    private readonly keyRepo: SigningKeyRepository,
    @Inject(PRIVATE_KEY_CIPHER) private readonly cipher: PrivateKeyCipher,
  ) {}

  /**
   * Sign `payload` with the active key. `iss`, `aud`, `iat`, `exp` and the
   * `kid` header are added. Throws `authorization.token.invalid` when no
   * key is active.
   */
  public async signWithActiveKey(
    tx: Tx,
    params: {
      payload: Record<string, unknown>;
      issuer: string;
      audience: string;
      ttlSeconds: number;
    },
  ): Promise<string> {
    const active = await this.keyRepo.findActive(tx);
    if (!active || !active.canSign()) {
      throw new DomainError(
        'authorization.token.invalid',
        'No active signing key available',
      );
    }
    const key = await this.privateKeyFor(active);
    return new SignJWT(params.payload)
      .setProtectedHeader({ alg: 'RS256', kid: active.kid, typ: 'JWT' })
      .setIssuer(params.issuer)
      .setAudience(params.audience)
      .setIssuedAt()
      .setExpirationTime(`${params.ttlSeconds}s`)
      .sign(key);
  }

  /**
   * Verify a JWT: signature (by the header's `kid`), RS256, issuer,
   * audience and expiry. Throws on any failure.
   */
  public async verifyAccessToken(params: {
    token: string;
    issuer: string;
    audience: string;
  }): Promise<JWTPayload> {
    const kid = decodeProtectedHeader(params.token).kid;
    if (typeof kid !== 'string') {
      throw new Error('Token header missing kid');
    }
    const now = Date.now();
    let cached = this.verifyingKeys.get(kid);
    if (!cached || now - cached.loadedAt > VERIFY_CACHE_TTL_MS) {
      cached = await this.loadVerifyingKey(kid);
      this.verifyingKeys.set(kid, cached);
    }
    if (cached.expiresAt !== null && cached.expiresAt.getTime() <= now) {
      throw new Error(`Signing key kid=${kid} has expired`);
    }
    // Pin the algorithm: never let the token's `alg` header choose it.
    const { payload } = await jwtVerify(params.token, cached.key, {
      issuer: params.issuer,
      audience: params.audience,
      algorithms: ['RS256'],
    });
    return payload;
  }

  /** Drop cached keys (after a rotation in this process). */
  public invalidateCache(): void {
    this.verifyingKeys.clear();
  }

  private async privateKeyFor(key: SigningKey): Promise<KeyLike> {
    let cryptoKey = this.signingKeys.get(key.kid);
    if (!cryptoKey) {
      const pem = this.cipher.open(key.sealedPrivateKey, key.kid);
      cryptoKey = await importPKCS8(pem, 'RS256');
      this.signingKeys.set(key.kid, cryptoKey);
    }
    return cryptoKey;
  }

  private async loadVerifyingKey(
    kid: string,
  ): Promise<{ key: KeyLike; expiresAt: Date | null; loadedAt: number }> {
    const key = await this.txRunner.run<SigningKey | null>((tx: Tx) =>
      this.keyRepo.findByKid(tx, kid),
    );
    if (!key) {
      throw new Error(`Unknown signing key kid=${kid}`);
    }
    return {
      key: await importSPKI(key.publicPem, 'RS256'),
      expiresAt: key.expiresAt,
      loadedAt: Date.now(),
    };
  }
}
