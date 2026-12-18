/**
 * SigningKeyLifecycleService — the state machine, against in-memory
 * fakes (no database):
 *   1. ensureActiveKey creates the first key once.
 *   2. tick pre-publishes a NEXT key `prepublish` before rotation is due,
 *      and promotes it only once due AND published long enough.
 *   3. rotateNow retires the old key with grace (normal) or expires every
 *      stored key at once (compromised).
 *   4. resealPrivateKeys seals legacy plaintext keys.
 */

import { ConfigService } from '@nestjs/config';
import { randomBytes } from 'node:crypto';
import { SigningKeyLifecycleService } from './signing-key-lifecycle.service';
import { SigningKey } from '../../domain/aggregates/signing-key';
import { SigningKeyRepository } from '../../domain/ports/signing-key.repository.port';
import { AesGcmPrivateKeyCipher } from '../../infrastructure/crypto/aes-gcm-private-key-cipher';
import type { RsaKeyPairGenerator } from '../../infrastructure/crypto/jose-rsa-key-pair-generator';
import type { Tx } from '../../../shared/domain/persistence/tx';

const DAY = 24 * 60 * 60 * 1000;
const PREPUBLISH_S = 3600;

class InMemoryKeys extends SigningKeyRepository {
  public readonly rows = new Map<string, SigningKey>();
  public lockLifecycle(): Promise<void> {
    return Promise.resolve();
  }
  public findActive(): Promise<SigningKey | null> {
    return Promise.resolve(this.byStatus('ACTIVE'));
  }
  public findNext(): Promise<SigningKey | null> {
    return Promise.resolve(this.byStatus('NEXT'));
  }
  public findByKid(_tx: Tx, kid: string): Promise<SigningKey | null> {
    return Promise.resolve(this.rows.get(kid) ?? null);
  }
  public findVerifyingAt(
    _tx: Tx,
    when: Date,
  ): Promise<ReadonlyArray<SigningKey>> {
    return Promise.resolve(
      [...this.rows.values()].filter((k) => k.canVerifyAt(when)),
    );
  }
  public findAll(): Promise<ReadonlyArray<SigningKey>> {
    return Promise.resolve([...this.rows.values()]);
  }
  public save(_tx: Tx, key: SigningKey): Promise<SigningKey> {
    if (key.status === 'ACTIVE' || key.status === 'NEXT') {
      const clash = this.byStatus(key.status);
      // Mirror the partial unique indexes.
      if (clash && clash.kid !== key.kid) {
        throw new Error(`second ${key.status} key`);
      }
    }
    this.rows.set(key.kid, key);
    return Promise.resolve(key);
  }
  public status(kid: string): string | undefined {
    return this.rows.get(kid)?.status;
  }
  private byStatus(status: string): SigningKey | null {
    return [...this.rows.values()].find((k) => k.status === status) ?? null;
  }
}

function setup(rotationIntervalDays = 30) {
  let now = new Date('2026-12-01T00:00:00.000Z');
  let n = 0;
  const keys = new InMemoryKeys();
  const signingKeys = {
    encryptionKey: randomBytes(32).toString('base64'),
    previousEncryptionKey: null,
    rotationIntervalDays,
    prepublishSeconds: PREPUBLISH_S,
    jwksMaxAgeSeconds: 300,
  };
  const config = {
    getOrThrow: (k: string) =>
      ({
        signingKeys,
        'jwt.accessTokenTtl': 900,
        'mfa.pendingTokenTtlSeconds': 600,
      })[k],
  } as unknown as ConfigService;
  const generator: RsaKeyPairGenerator = {
    generate: () => {
      n += 1;
      return Promise.resolve({
        kid: `k${n}`,
        privatePem: `-----BEGIN PRIVATE KEY-----\nkey ${n}\n-----END PRIVATE KEY-----\n`,
        publicPem: `-----BEGIN PUBLIC KEY-----\npub ${n}\n-----END PUBLIC KEY-----\n`,
      });
    },
  };
  const cipher = new AesGcmPrivateKeyCipher(config);
  const service = new SigningKeyLifecycleService(
    { run: (work) => work({}) },
    { now: () => now },
    { generate: () => `id-${n}-${Math.random()}` },
    keys,
    generator,
    cipher,
    config,
  );
  const advance = (ms: number) => {
    now = new Date(now.getTime() + ms);
  };
  return { service, keys, cipher, advance, now: () => now };
}

describe('SigningKeyLifecycleService', () => {
  it('ensureActiveKey creates the first key once, sealed', async () => {
    const { service, keys, cipher } = setup();
    expect(await service.ensureActiveKey()).toEqual({
      kid: 'k1',
      created: true,
    });
    expect(await service.ensureActiveKey()).toEqual({
      kid: 'k1',
      created: false,
    });
    const k1 = keys.rows.get('k1')!;
    expect(k1.status).toBe('ACTIVE');
    expect(cipher.isSealedWithCurrentKey(k1.sealedPrivateKey)).toBe(true);
  });

  it('tick pre-publishes, then promotes only when due and published long enough', async () => {
    const { service, keys, advance } = setup(30);
    await service.ensureActiveKey();

    advance(29 * DAY);
    expect(await service.tick()).toBe('none');

    // Within the pre-publish window before the 30-day mark.
    advance(DAY - (PREPUBLISH_S - 60) * 1000);
    expect(await service.tick()).toBe('prepublished');
    expect(keys.status('k2')).toBe('NEXT');
    expect(keys.status('k1')).toBe('ACTIVE');

    // Due, but k2 has not been published for the full window yet.
    advance(30 * 60 * 1000);
    expect(await service.tick()).toBe('none');

    advance(31 * 60 * 1000);
    expect(await service.tick()).toBe('rotated');
    expect(keys.status('k2')).toBe('ACTIVE');
    const k1 = keys.rows.get('k1')!;
    expect(k1.status).toBe('RETIRED');
    // Retired with grace: longest token TTL (900 s) + 300 s skew.
    expect(k1.expiresAt!.getTime() - k1.retiredAt!.getTime()).toBe(1200 * 1000);
  });

  it('tick does nothing on schedule when rotation is off', async () => {
    const { service, advance } = setup(0);
    await service.ensureActiveKey();
    advance(365 * DAY);
    expect(await service.tick()).toBe('none');
  });

  it('tick restores an active key if there is none', async () => {
    const { service, keys } = setup();
    expect(await service.tick()).toBe('created');
    expect(keys.status('k1')).toBe('ACTIVE');
  });

  it('rotateNow promotes the pre-published key and retires the old one with grace', async () => {
    const { service, keys, advance } = setup(30);
    await service.ensureActiveKey();
    advance(30 * DAY - (PREPUBLISH_S - 60) * 1000);
    await service.tick(); // k2 pre-published

    const result = await service.rotateNow({ compromised: false });
    expect(result).toEqual({ kid: 'k2', retiredKid: 'k1' });
    const k1 = keys.rows.get('k1')!;
    expect(k1.status).toBe('RETIRED');
    expect(k1.expiresAt!.getTime()).toBeGreaterThan(k1.retiredAt!.getTime());
  });

  it('rotateNow({ compromised }) expires every stored key now and activates a fresh one', async () => {
    const { service, keys, advance, now } = setup(30);
    await service.ensureActiveKey();
    advance(30 * DAY - (PREPUBLISH_S - 60) * 1000);
    await service.tick(); // k2 pre-published

    const result = await service.rotateNow({ compromised: true });
    expect(result).toEqual({ kid: 'k3', retiredKid: 'k1' });
    for (const kid of ['k1', 'k2']) {
      const key = keys.rows.get(kid)!;
      expect(key.status).toBe('RETIRED');
      expect(key.canVerifyAt(now())).toBe(false);
    }
    expect(keys.status('k3')).toBe('ACTIVE');
  });

  it('resealPrivateKeys seals legacy plaintext keys', async () => {
    const { service, keys, cipher } = setup();
    const legacyPem =
      '-----BEGIN PRIVATE KEY-----\nlegacy\n-----END PRIVATE KEY-----\n';
    await keys.save(
      {},
      SigningKey.fromPersistence({
        id: 'legacy',
        kid: 'legacy',
        algorithm: 'RS256',
        sealedPrivateKey: legacyPem,
        publicPem:
          '-----BEGIN PUBLIC KEY-----\nlegacy\n-----END PUBLIC KEY-----\n',
        createdAt: new Date(),
        status: 'ACTIVE',
        activatedAt: new Date(),
        retiredAt: null,
        expiresAt: null,
      }),
    );
    expect(await service.resealPrivateKeys()).toBe(1);
    const sealed = keys.rows.get('legacy')!.sealedPrivateKey;
    expect(sealed).not.toContain('PRIVATE KEY');
    expect(cipher.open(sealed, 'legacy')).toBe(legacyPem);
    expect(await service.resealPrivateKeys()).toBe(0);
  });
});
