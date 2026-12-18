/**
 * Seals signing private keys for storage, and opens them for use.
 *
 * Sealing is bound to the key's `kid`: a sealed value only opens for the
 * row it was written for, so ciphertext can't be swapped between rows.
 *
 * The current implementation uses a key-encryption key from the
 * environment (`AesGcmPrivateKeyCipher`); a cloud KMS can replace it
 * behind this port without touching the lifecycle or the signer.
 */
export abstract class PrivateKeyCipher {
  /** Seal a PKCS#8 PEM under the current key-encryption key. */
  public abstract seal(privatePem: string, kid: string): string;

  /** Open a sealed value (current or previous key-encryption key). */
  public abstract open(sealed: string, kid: string): string;

  /**
   * False for a value that must be (re-)sealed: legacy plaintext PEM, or
   * ciphertext under a previous key-encryption key.
   */
  public abstract isSealedWithCurrentKey(value: string): boolean;
}

export const PRIVATE_KEY_CIPHER = Symbol('PrivateKeyCipher');
