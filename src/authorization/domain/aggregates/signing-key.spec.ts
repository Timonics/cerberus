import {
  VERIFICATION_CLOCK_SKEW_SECONDS,
  retiredKeyExpiresAt,
} from './signing-key';

describe('retiredKeyExpiresAt', () => {
  it('keeps a retired key verifying for the longest token lifetime plus clock skew', () => {
    const retiredAt = new Date('2026-12-18T10:00:00.000Z');
    const expiresAt = retiredKeyExpiresAt(retiredAt, 900);
    expect(expiresAt.getTime() - retiredAt.getTime()).toBe(
      (900 + VERIFICATION_CLOCK_SKEW_SECONDS) * 1000,
    );
  });

  it('is bounded — a retired key never verifies forever', () => {
    const retiredAt = new Date();
    // The largest access-token TTL the config accepts is 86 400 s.
    const expiresAt = retiredKeyExpiresAt(retiredAt, 86_400);
    expect(expiresAt.getTime()).toBeLessThan(
      retiredAt.getTime() + 2 * 24 * 60 * 60 * 1000,
    );
  });
});
