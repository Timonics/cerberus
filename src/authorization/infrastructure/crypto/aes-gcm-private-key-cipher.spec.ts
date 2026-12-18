import { ConfigService } from '@nestjs/config';
import { randomBytes } from 'node:crypto';
import { AesGcmPrivateKeyCipher } from './aes-gcm-private-key-cipher';

const PEM =
  '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n';

function cipherWith(
  encryptionKey: string,
  previousEncryptionKey: string | null = null,
): AesGcmPrivateKeyCipher {
  const config = {
    getOrThrow: () => ({ encryptionKey, previousEncryptionKey }),
  } as unknown as ConfigService;
  return new AesGcmPrivateKeyCipher(config);
}

const newKek = () => randomBytes(32).toString('base64');

describe('AesGcmPrivateKeyCipher', () => {
  it('round-trips, and never stores the PEM in clear', () => {
    const cipher = cipherWith(newKek());
    const sealed = cipher.seal(PEM, 'kid-1');
    expect(sealed.startsWith('sk1:')).toBe(true);
    expect(sealed).not.toContain('PRIVATE KEY');
    expect(cipher.open(sealed, 'kid-1')).toBe(PEM);
    expect(cipher.isSealedWithCurrentKey(sealed)).toBe(true);
  });

  it('binds the ciphertext to its kid (rows cannot be swapped)', () => {
    const cipher = cipherWith(newKek());
    const sealed = cipher.seal(PEM, 'kid-1');
    expect(() => cipher.open(sealed, 'kid-2')).toThrow();
  });

  it('rejects a tampered ciphertext', () => {
    const cipher = cipherWith(newKek());
    const parts = cipher.seal(PEM, 'kid-1').split(':');
    const ct = Buffer.from(parts[4], 'base64url');
    ct[0] ^= 0xff;
    parts[4] = ct.toString('base64url');
    expect(() => cipher.open(parts.join(':'), 'kid-1')).toThrow();
  });

  it('opens values sealed under the previous key, and flags them for re-sealing', () => {
    const oldKek = newKek();
    const sealedUnderOld = cipherWith(oldKek).seal(PEM, 'kid-1');
    const rotated = cipherWith(newKek(), oldKek);
    expect(rotated.open(sealedUnderOld, 'kid-1')).toBe(PEM);
    expect(rotated.isSealedWithCurrentKey(sealedUnderOld)).toBe(false);
  });

  it('refuses a value sealed under an unknown key', () => {
    const sealed = cipherWith(newKek()).seal(PEM, 'kid-1');
    expect(() => cipherWith(newKek()).open(sealed, 'kid-1')).toThrow(
      /unknown encryption key/,
    );
  });

  it('still opens a legacy plaintext PEM, and flags it for sealing', () => {
    const cipher = cipherWith(newKek());
    expect(cipher.open(PEM, 'kid-1')).toBe(PEM);
    expect(cipher.isSealedWithCurrentKey(PEM)).toBe(false);
  });
});
