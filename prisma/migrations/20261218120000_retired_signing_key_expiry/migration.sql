-- Retired signing keys were never given an `expiresAt`, so they stayed in
-- the JWKS and kept verifying forever. Rotation now sets it; this gives
-- keys retired before the fix the same bound. 1 day 5 minutes covers the
-- longest access-token lifetime the config allows (ACCESS_TOKEN_TTL max
-- 86400 s) plus clock skew, so no still-valid token loses its key.
UPDATE "signing_keys"
SET "expiresAt" = COALESCE("retiredAt", "createdAt") + INTERVAL '1 day 5 minutes'
WHERE "isCurrent" = false
  AND "expiresAt" IS NULL;
