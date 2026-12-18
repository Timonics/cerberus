import * as argon2 from 'argon2';
import { hashApiSecret, verifyApiSecret } from './api-secret-hash';

describe('api-secret-hash', () => {
  it('verifies the secret it hashed, and nothing else', async () => {
    const stored = hashApiSecret('cerb_app_secret-one');
    expect(stored).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(await verifyApiSecret(stored, 'cerb_app_secret-one')).toBe(true);
    expect(await verifyApiSecret(stored, 'cerb_app_secret-two')).toBe(false);
  });

  it('still verifies legacy argon2 hashes', async () => {
    const legacy = await argon2.hash('old-secret');
    expect(await verifyApiSecret(legacy, 'old-secret')).toBe(true);
    expect(await verifyApiSecret(legacy, 'wrong')).toBe(false);
  });

  it('rejects an unknown hash format', async () => {
    expect(await verifyApiSecret('md5:abc', 'anything')).toBe(false);
  });
});
