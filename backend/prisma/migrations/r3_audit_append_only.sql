-- Member 03 (Rajapakshe R.M.N.N. - 225086D) — R3 Security Logging and Audit Policy
-- Adds structured attribution + tamper-evident hash chain columns to AuditLog
-- and enforces append-only database privileges for the application runtime role (Policy 6.5).

ALTER TABLE "AuditLog"
  ADD COLUMN IF NOT EXISTS "actorRole" TEXT,
  ADD COLUMN IF NOT EXISTS "departmentId" TEXT,
  ADD COLUMN IF NOT EXISTS "prevHash" TEXT,
  ADD COLUMN IF NOT EXISTS "entryHash" TEXT;

CREATE INDEX IF NOT EXISTS "AuditLog_departmentId_idx" ON "AuditLog"("departmentId");
CREATE INDEX IF NOT EXISTS "AuditLog_createdAt_idx" ON "AuditLog"("createdAt");
CREATE INDEX IF NOT EXISTS "AuditLog_action_idx" ON "AuditLog"("action");

-- Apply append-only privilege separation in production (replace ims_app_user with your DB user):
-- REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog" FROM ims_app_user;
-- GRANT SELECT, INSERT ON "AuditLog" TO ims_app_user;
