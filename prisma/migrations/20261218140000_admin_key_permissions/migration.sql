-- Admin keys carry explicit permissions instead of a role nothing checked.
-- Existing keys keep full access ("*"); new keys are issued with only what
-- they need.
ALTER TABLE "admin_api_keys" ADD COLUMN "permissions" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
UPDATE "admin_api_keys" SET "permissions" = ARRAY['*']::TEXT[];

ALTER TABLE "admin_api_keys" DROP COLUMN "role";
DROP TYPE IF EXISTS "admin_role";

-- New-format keys (cerb_admin_<id>_<secret>) are found by id; only legacy
-- keys need the HMAC lookup token.
ALTER TABLE "admin_api_keys" ALTER COLUMN "lookupToken" DROP NOT NULL;
