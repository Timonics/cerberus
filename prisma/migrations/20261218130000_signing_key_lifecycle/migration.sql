-- Signing-key lifecycle: NEXT (published, not signing) → ACTIVE (signing)
-- → RETIRED (verify-only until expiresAt). Replaces the isCurrent flag.

CREATE TYPE "SigningKeyStatus" AS ENUM ('NEXT', 'ACTIVE', 'RETIRED');

ALTER TABLE "signing_keys"
  ADD COLUMN "status" "SigningKeyStatus" NOT NULL DEFAULT 'NEXT',
  ADD COLUMN "activatedAt" TIMESTAMP(3);

UPDATE "signing_keys"
SET "status" = CASE WHEN "isCurrent" THEN 'ACTIVE'::"SigningKeyStatus"
                    ELSE 'RETIRED'::"SigningKeyStatus" END,
    "activatedAt" = "createdAt";

-- A retired key must have an expiry (20261218120000 backfilled these;
-- repeated here so this migration stands on its own).
UPDATE "signing_keys"
SET "expiresAt" = COALESCE("retiredAt", "createdAt") + INTERVAL '1 day 5 minutes'
WHERE "status" = 'RETIRED' AND "expiresAt" IS NULL;

DROP INDEX IF EXISTS "signing_keys_one_current";
DROP INDEX IF EXISTS "signing_keys_isCurrent_idx";
ALTER TABLE "signing_keys" DROP COLUMN "isCurrent";

CREATE INDEX "signing_keys_status_idx" ON "signing_keys"("status");
-- Prisma cannot express partial indexes; these live in SQL only.
CREATE UNIQUE INDEX "signing_keys_one_active" ON "signing_keys" ("status") WHERE "status" = 'ACTIVE';
CREATE UNIQUE INDEX "signing_keys_one_next" ON "signing_keys" ("status") WHERE "status" = 'NEXT';
