import { Injectable } from '@nestjs/common';
import {
  hashApiSecret,
  verifyApiSecret,
} from '../../../shared/infrastructure/security/api-secret-hash';

/**
 * Hashing for App API keys: SHA-256 of the 256-bit random secret (see
 * `hashApiSecret` for why a slow KDF is not needed here). Keys issued
 * before this change carry argon2 hashes and still verify.
 */
@Injectable()
export class AppApiKeyHasher {
  public hash(plaintext: string): Promise<string> {
    return Promise.resolve(hashApiSecret(plaintext));
  }

  public verify(hashStr: string, plaintext: string): Promise<boolean> {
    return verifyApiSecret(hashStr, plaintext);
  }
}

export const APP_API_KEY_HASHER = Symbol('AppApiKeyHasher');
