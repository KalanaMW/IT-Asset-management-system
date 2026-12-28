-- Member 01 (R1 - Spoofing Identity) Migration
-- Adds server-side JWT revocation counter (tokenVersion) to users table (Policy 4.3).

ALTER TABLE "User"
  ADD COLUMN IF NOT EXISTS "tokenVersion" INTEGER NOT NULL DEFAULT 0;
