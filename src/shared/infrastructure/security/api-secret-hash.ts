import { createHash, timingSafeEqual } from 'node:crypto';
import * as argon2 from 'argon2';

const SHA256_PREFIX = 'sha256:';

/**
 * Hash a machine-generated API secret (admin keys, app keys) for storage.
 *
 * These secrets are 256 bits from a CSPRNG, so a fast hash is enough: no
 * dictionary or brute force can reach them, and a slow KDF (argon2) only
 * adds latency to every authenticated request. Passwords — low-entropy,
 * human-chosen — keep argon2id; this is not for them.
 */
export function hashApiSecret(secret: string): string {
  return SHA256_PREFIX + sha256Hex(secret);
}

/**
 * Check `secret` against a stored hash, in constant time.
 *
 * Accepts the current `sha256:<hex>` format and legacy argon2 hashes
 * (keys issued before the switch keep working until they expire or are
 * rotated).
 */
export async function verifyApiSecret(
  storedHash: string,
  secret: string,
): Promise<boolean> {
  if (storedHash.startsWith(SHA256_PREFIX)) {
    const expected = Buffer.from(storedHash.slice(SHA256_PREFIX.length), 'hex');
    const actual = Buffer.from(sha256Hex(secret), 'hex');
    return (
      expected.length === actual.length && timingSafeEqual(expected, actual)
    );
  }
  if (storedHash.startsWith('$argon2')) {
    try {
      return await argon2.verify(storedHash, secret);
    } catch {
      return false;
    }
  }
  return false;
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}
