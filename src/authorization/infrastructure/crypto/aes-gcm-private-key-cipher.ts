import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from 'node:crypto';
import { AppConfig } from '../../../config/configuration';
import { PrivateKeyCipher } from '../../domain/ports/private-key-cipher.port';

const PREFIX = 'sk1';
const LEGACY_PEM = '-----BEGIN';

interface Kek {
  /** Short fingerprint written into each sealed value. */
  id: string;
  key: Buffer;
}

/**
 * AES-256-GCM sealing of signing private keys under a key-encryption key
 * (KEK) from the environment.
 *
 * Sealed format: `sk1:<kekId>:<iv>:<tag>:<ciphertext>` (base64url parts).
 * `kekId` is the first 8 hex characters of SHA-256(KEK), so a value names
 * the KEK that sealed it; the row's `kid` is the GCM additional data.
 *
 * Changing SIGNING_KEY_ENCRYPTION_KEY: move the old value to
 * SIGNING_KEY_ENCRYPTION_KEY_PREVIOUS, set the new one, restart — boot
 * re-seals every key under the new KEK — then drop the previous value.
 *
 * A legacy plaintext PEM (written before encryption) still opens, so a
 * deploy can't strand its own keys; boot seals those rows.
 */
@Injectable()
export class AesGcmPrivateKeyCipher extends PrivateKeyCipher {
  private readonly current: Kek;
  private readonly previous: Kek | null;

  public constructor(config: ConfigService) {
    super();
    const cfg = config.getOrThrow<AppConfig['signingKeys']>('signingKeys');
    this.current = toKek(cfg.encryptionKey);
    this.previous = cfg.previousEncryptionKey
      ? toKek(cfg.previousEncryptionKey)
      : null;
  }

  public seal(privatePem: string, kid: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.current.key, iv);
    cipher.setAAD(Buffer.from(kid, 'utf8'));
    const ciphertext = Buffer.concat([
      cipher.update(privatePem, 'utf8'),
      cipher.final(),
    ]);
    return [
      PREFIX,
      this.current.id,
      iv.toString('base64url'),
      cipher.getAuthTag().toString('base64url'),
      ciphertext.toString('base64url'),
    ].join(':');
  }

  public open(sealed: string, kid: string): string {
    if (sealed.startsWith(LEGACY_PEM)) {
      return sealed;
    }
    const parts = sealed.split(':');
    if (parts.length !== 5 || parts[0] !== PREFIX) {
      throw new Error(`Signing key kid=${kid} has an unreadable private key`);
    }
    const [, kekId, iv, tag, ciphertext] = parts;
    const kek = [this.current, this.previous].find((k) => k?.id === kekId);
    if (!kek) {
      throw new Error(
        `Signing key kid=${kid} was sealed under an unknown encryption key (${kekId}); set SIGNING_KEY_ENCRYPTION_KEY or SIGNING_KEY_ENCRYPTION_KEY_PREVIOUS`,
      );
    }
    const decipher = createDecipheriv(
      'aes-256-gcm',
      kek.key,
      Buffer.from(iv, 'base64url'),
    );
    decipher.setAAD(Buffer.from(kid, 'utf8'));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
  }

  public isSealedWithCurrentKey(value: string): boolean {
    return value.startsWith(`${PREFIX}:${this.current.id}:`);
  }
}

function toKek(base64: string): Kek {
  const key = Buffer.from(base64, 'base64');
  if (key.length !== 32) {
    throw new Error('Signing-key encryption key must be 32 bytes');
  }
  return {
    id: createHash('sha256').update(key).digest('hex').slice(0, 8),
    key,
  };
}
