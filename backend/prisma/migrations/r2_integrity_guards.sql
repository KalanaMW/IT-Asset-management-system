-- Member 02 (R2 - Tampering) Migration
-- Adds expired status, single-reversal lock column, and staged import integrity digest (Policy 5.3 & 5.5).

ALTER TYPE "RequestStatus" ADD VALUE IF NOT EXISTS 'expired';

ALTER TABLE "StockMovement"
  ADD COLUMN IF NOT EXISTS "reversedByMovementId" TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS "StockMovement_reversedByMovementId_key"
  ON "StockMovement"("reversedByMovementId")
  WHERE "reversedByMovementId" IS NOT NULL;

ALTER TABLE "ImportRequest"
  ADD COLUMN IF NOT EXISTS "stagedPayload" TEXT,
  ADD COLUMN IF NOT EXISTS "payloadSha256" TEXT;
