import { Inject, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  CLOCK,
  Clock,
  ID_GENERATOR,
  IdGenerator,
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { AppConfig } from '../../../config/configuration';
import { SigningKey } from '../../domain/aggregates/signing-key';
import {
  SIGNING_KEY_REPOSITORY,
  SigningKeyRepository,
} from '../../domain/ports/signing-key.repository.port';
import {
  PRIVATE_KEY_CIPHER,
  PrivateKeyCipher,
} from '../../domain/ports/private-key-cipher.port';
import {
  RSA_KEY_PAIR_GENERATOR,
  RsaKeyPairGenerator,
} from '../../infrastructure/crypto/jose-rsa-key-pair-generator';

export type LifecycleTickOutcome =
  'none' | 'created' | 'prepublished' | 'rotated';

export interface RotationResult {
  /** The key that now signs. */
  kid: string;
  /** The key it replaced, if there was one. */
  retiredKid: string | null;
}

/**
 * The only place signing keys change state.
 *
 *   * `ensureActiveKey` — at boot / bootstrap: a deployment always has a
 *     key that signs (creating the first one if needed).
 *   * `tick` — scheduled rotation. A NEXT key is generated and published
 *     `prepublishSeconds` before the rotation is due, then promoted:
 *     verifiers that cache the JWKS already know it when its first
 *     token arrives.
 *   * `rotateNow` — operator rotation. With `compromised`, the old keys
 *     stop verifying at once (every token they signed dies) instead of
 *     after the usual grace.
 *   * `resealPrivateKeys` — at boot: seals legacy plaintext keys and
 *     re-seals keys under a previous encryption key.
 *
 * Every change runs in one transaction holding the lifecycle advisory
 * lock, so replicas, the admin app and the CLI can't race.
 */
@Injectable()
export class SigningKeyLifecycleService {
  private readonly logger = new Logger(SigningKeyLifecycleService.name);

  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(ID_GENERATOR) private readonly idGenerator: IdGenerator,
    @Inject(SIGNING_KEY_REPOSITORY)
    private readonly keyRepo: SigningKeyRepository,
    @Inject(RSA_KEY_PAIR_GENERATOR)
    private readonly keyPairGen: RsaKeyPairGenerator,
    @Inject(PRIVATE_KEY_CIPHER) private readonly cipher: PrivateKeyCipher,
    private readonly config: ConfigService,
  ) {}

  public async ensureActiveKey(): Promise<{ kid: string; created: boolean }> {
    return this.locked(async (tx) => {
      const active = await this.keyRepo.findActive(tx);
      if (active) return { kid: active.kid, created: false };
      const activated = await this.activateNextOrNew(tx);
      this.logger.log(`Created the active signing key kid=${activated.kid}`);
      return { kid: activated.kid, created: true };
    });
  }

  public async tick(): Promise<LifecycleTickOutcome> {
    return this.locked(async (tx) => {
      const now = this.clock.now();
      const active = await this.keyRepo.findActive(tx);
      if (!active) {
        const activated = await this.activateNextOrNew(tx);
        this.logger.warn(
          `No active signing key — activated kid=${activated.kid}`,
        );
        return 'created';
      }

      const { rotationIntervalMs, prepublishMs } = this.schedule();
      if (rotationIntervalMs === 0) return 'none';

      const startedAt = (active.activatedAt ?? active.createdAt).getTime();
      const dueAt = startedAt + rotationIntervalMs;
      const next = await this.keyRepo.findNext(tx);

      if (!next) {
        if (now.getTime() < dueAt - prepublishMs) return 'none';
        const created = await this.keyRepo.save(tx, await this.newKey());
        this.logger.log(
          `Pre-published signing key kid=${created.kid}; it takes over from kid=${active.kid} in ${Math.round(prepublishMs / 1000)}s`,
        );
        return 'prepublished';
      }

      const publishedLongEnough =
        now.getTime() >= next.createdAt.getTime() + prepublishMs;
      if (now.getTime() < dueAt || !publishedLongEnough) return 'none';

      // Retire before activating: the one-ACTIVE index would refuse the
      // other order.
      await this.keyRepo.save(
        tx,
        active.retire(this.clock, this.longestTokenTtlSeconds()),
      );
      await this.keyRepo.save(tx, next.activate(this.clock));
      this.logger.log(
        `Rotated signing key: kid=${next.kid} now signs, kid=${active.kid} retired`,
      );
      return 'rotated';
    });
  }

  public async rotateNow(options: {
    compromised: boolean;
  }): Promise<RotationResult> {
    return this.locked(async (tx) => {
      const active = await this.keyRepo.findActive(tx);
      const next = await this.keyRepo.findNext(tx);

      // A compromise may have exposed every stored key: never promote the
      // pre-published one, kill it too.
      if (options.compromised && next) {
        await this.keyRepo.save(tx, next.expireNow(this.clock));
      }
      if (active) {
        await this.keyRepo.save(
          tx,
          options.compromised
            ? active.expireNow(this.clock)
            : active.retire(this.clock, this.longestTokenTtlSeconds()),
        );
      }
      const incoming =
        !options.compromised && next ? next : await this.newKey();
      const activated = await this.keyRepo.save(
        tx,
        incoming.activate(this.clock),
      );

      const how = options.compromised ? 'EMERGENCY rotation' : 'Rotation';
      this.logger.warn(
        `${how}: kid=${activated.kid} now signs${active ? `, kid=${active.kid} ${options.compromised ? 'expired' : 'retired'}` : ''}`,
      );
      return { kid: activated.kid, retiredKid: active?.kid ?? null };
    });
  }

  public async resealPrivateKeys(): Promise<number> {
    return this.locked(async (tx) => {
      const now = this.clock.now();
      let resealed = 0;
      for (const key of await this.keyRepo.findAll(tx)) {
        if (this.cipher.isSealedWithCurrentKey(key.sealedPrivateKey)) continue;
        let privatePem: string;
        try {
          privatePem = this.cipher.open(key.sealedPrivateKey, key.kid);
        } catch (err) {
          // An expired key that can't be opened is useless anyway; one
          // that still signs or verifies must be readable.
          if (!key.canVerifyAt(now)) continue;
          throw err;
        }
        await this.keyRepo.save(
          tx,
          key.withSealedPrivateKey(this.cipher.seal(privatePem, key.kid)),
        );
        resealed += 1;
      }
      if (resealed > 0) {
        this.logger.log(
          `Sealed ${resealed} signing key(s) under the current encryption key`,
        );
      }
      return resealed;
    });
  }

  private locked<T>(work: (tx: Tx) => Promise<T>): Promise<T> {
    return this.txRunner.run<T>(async (tx) => {
      await this.keyRepo.lockLifecycle(tx);
      return work(tx);
    });
  }

  private async activateNextOrNew(tx: Tx): Promise<SigningKey> {
    const next = await this.keyRepo.findNext(tx);
    return this.keyRepo.save(
      tx,
      (next ?? (await this.newKey())).activate(this.clock),
    );
  }

  private async newKey(): Promise<SigningKey> {
    const { privatePem, publicPem, kid } = await this.keyPairGen.generate();
    return SigningKey.createNext({
      id: this.idGenerator.generate(),
      kid,
      algorithm: 'RS256',
      sealedPrivateKey: this.cipher.seal(privatePem, kid),
      publicPem,
      clock: this.clock,
    });
  }

  private schedule(): { rotationIntervalMs: number; prepublishMs: number } {
    const cfg = this.config.getOrThrow<AppConfig['signingKeys']>('signingKeys');
    return {
      rotationIntervalMs: cfg.rotationIntervalDays * 24 * 60 * 60 * 1000,
      // Never shorter than the JWKS cache lifetime, or a cached JWKS
      // could miss the key when its first token arrives.
      prepublishMs:
        Math.max(cfg.prepublishSeconds, cfg.jwksMaxAgeSeconds) * 1000,
    };
  }

  /** The longest lifetime of any token a signing key signs. */
  public longestTokenTtlSeconds(): number {
    return Math.max(
      this.config.getOrThrow<AppConfig['jwt']['accessTokenTtl']>(
        'jwt.accessTokenTtl',
      ),
      this.config.getOrThrow<AppConfig['mfa']['pendingTokenTtlSeconds']>(
        'mfa.pendingTokenTtlSeconds',
      ),
    );
  }
}
