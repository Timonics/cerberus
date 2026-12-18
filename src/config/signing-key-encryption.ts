/**
 * Dev-only default for SIGNING_KEY_ENCRYPTION_KEY (base64 of 32 bytes).
 * The env validator refuses it in production.
 */
export const DEV_SIGNING_KEY_ENCRYPTION_KEY = Buffer.from(
  'dev-only-signing-key-kek-32bytes',
  'utf8',
).toString('base64');

/** True when `value` is standard base64 that decodes to exactly 32 bytes. */
export function isBase64Key32(value: string): boolean {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
  return Buffer.from(value, 'base64').length === 32;
}
