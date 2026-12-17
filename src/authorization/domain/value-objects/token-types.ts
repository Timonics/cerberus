/**
 * The `typ` claim values Cerberus mints.
 *
 *   * `user` — a user's access token (login, refresh, MFA verify).
 *   * `app` — an app's access token (OAuth `client_credentials`).
 *   * `mfa_pending` — the short-lived token login returns while a user
 *     still owes a second factor. It is also minted for a different
 *     audience (`JWT_MFA_AUDIENCE`), so it fails verification anywhere
 *     an access token is expected; the distinct `typ` is a second,
 *     independent check.
 */
export const USER_TOKEN_TYPE = 'user';
export const APP_TOKEN_TYPE = 'app';
export const MFA_PENDING_TOKEN_TYPE = 'mfa_pending';

/** The only `typ` values an access-token verifier accepts. */
export const ACCESS_TOKEN_TYPES: ReadonlySet<string> = new Set([
  USER_TOKEN_TYPE,
  APP_TOKEN_TYPE,
]);
