import crypto from 'crypto';
import { Request } from 'express';
import prisma from './prisma';

const SENSITIVE_KEY_RE = /(password|passhash|token|authorization|secret|cookie|jwt|apikey|api_key)/i;
const GENESIS_HASH = '0'.repeat(64);
const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const FAILURE_ALERT_THRESHOLD = 5;

// In-memory sliding window tracker for repeated failure / denial alerts (Policy 6.7)
const failureWindow = new Map<string, number[]>();

export function resetAlertWindows(): void {
  failureWindow.clear();
}

export function redactSensitive<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map(item => redactSensitive(item)) as unknown as T;
  }
  if (typeof value === 'object' && !(value instanceof Date)) {
    const cleaned: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(key)) {
        cleaned[key] = '[REDACTED]';
      } else {
        cleaned[key] = redactSensitive(val);
      }
    }
    return cleaned as T;
  }
  return value;
}

export function getClientIp(req: Request): string {
  // Rely on Express's verified req.ip (with app.set('trust proxy', 1)) rather than
  // raw spoofable X-Forwarded-For headers (Policy 6.2).
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function getRequestMeta(req: Request): {
  ipAddress: string;
  userAgent: string;
  requestId: string;
  actorRole?: string;
  departmentId?: string | null;
} {
  const authReq = req as Request & { userRole?: string; departmentId?: string };
  return {
    ipAddress: getClientIp(req),
    userAgent: (req.headers['user-agent'] ?? 'unknown').slice(0, 500),
    requestId: req.requestId ?? '',
    actorRole: authReq.userRole,
    departmentId: authReq.departmentId ?? null,
  };
}

export interface AuditParams {
  userId?: string | null;
  actorRole?: string | null;
  departmentId?: string | null;
  action: string;
  entityType: string;
  entityId: string;
  changes?: object;
  oldValues?: object;
  newValues?: object;
  ipAddress?: string;
  userAgent?: string;
  requestId?: string;
  /** When true, audit persistence failure throws and rolls back enclosing transaction (Policy 6.4). */
  strict?: boolean;
}

export function computeAuditHash(prevHash: string, payload: Record<string, unknown>): string {
  const canonical = JSON.stringify({ prevHash, ...payload });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function recordFailureAndCheckAlert(action: string, key: string): boolean {
  if (!['LOGIN_FAILURE', 'AUTH_DENIED_401', 'ACCESS_DENIED_403'].includes(action)) {
    return false;
  }
  const now = Date.now();
  const bucketKey = `${action}:${key}`;
  const timestamps = (failureWindow.get(bucketKey) ?? []).filter(t => now - t <= FAILURE_WINDOW_MS);
  timestamps.push(now);
  failureWindow.set(bucketKey, timestamps);
  return timestamps.length === FAILURE_ALERT_THRESHOLD;
}

export async function logAudit(params: AuditParams, tx?: any): Promise<void> {
  const client = tx ?? prisma;
  try {
    const safeChanges = params.changes ? JSON.stringify(redactSensitive(params.changes)) : null;
    const safeOld = params.oldValues ? JSON.stringify(redactSensitive(params.oldValues)) : null;
    const safeNew = params.newValues ? JSON.stringify(redactSensitive(params.newValues)) : null;

    // Fetch previous entry hash if supported by the client/mock (Policy 6.5)
    let prevHash = GENESIS_HASH;
    if (typeof client.auditLog?.findFirst === 'function') {
      const latest = await client.auditLog.findFirst({
        orderBy: { createdAt: 'desc' },
        select: { entryHash: true },
      });
      if (latest?.entryHash) prevHash = latest.entryHash;
    }

    const corePayload = {
      userId: params.userId ?? null,
      actorRole: params.actorRole ?? null,
      departmentId: params.departmentId ?? null,
      action: params.action,
      entityType: params.entityType,
      entityId: params.entityId,
      changes: safeChanges,
      oldValues: safeOld,
      newValues: safeNew,
      ipAddress: params.ipAddress ?? null,
      requestId: params.requestId ?? null,
    };
    const entryHash = computeAuditHash(prevHash, corePayload);

    await client.auditLog.create({
      data: {
        ...corePayload,
        userAgent: params.userAgent ?? null,
        prevHash,
        entryHash,
      },
    });

    // Policy 6.7: Raise security alert on repeated auth failures or 403 denials
    const alertKey = params.userId || params.ipAddress || 'unknown';
    if (recordFailureAndCheckAlert(params.action, alertKey)) {
      const alertPayload = {
        userId: params.userId ?? null,
        actorRole: params.actorRole ?? 'system',
        departmentId: params.departmentId ?? null,
        action: 'SECURITY_ALERT',
        entityType: 'security',
        entityId: alertKey,
        changes: JSON.stringify({
          triggeredBy: params.action,
          threshold: FAILURE_ALERT_THRESHOLD,
          windowMinutes: FAILURE_WINDOW_MS / 60000,
        }),
        oldValues: null,
        newValues: null,
        ipAddress: params.ipAddress ?? null,
        requestId: params.requestId ?? null,
      };
      const alertHash = computeAuditHash(entryHash, alertPayload);
      await client.auditLog.create({
        data: {
          ...alertPayload,
          userAgent: params.userAgent ?? null,
          prevHash: entryHash,
          entryHash: alertHash,
        },
      });
    }
  } catch (err) {
    console.error('[audit] Failed to write audit log:', err);
    if (params.strict) {
      throw err;
    }
  }
}

export async function verifyAuditLogChain(): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenEntryId: string | null;
}> {
  const entries = await prisma.auditLog.findMany({
    orderBy: { createdAt: 'asc' },
  });

  let expectedPrev = GENESIS_HASH;
  let checked = 0;

  for (const entry of entries) {
    if (!entry.entryHash) continue;
    checked += 1;
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, checkedCount: checked, brokenEntryId: entry.id };
    }
    const recomputed = computeAuditHash(entry.prevHash, {
      userId: entry.userId ?? null,
      actorRole: entry.actorRole ?? null,
      departmentId: entry.departmentId ?? null,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      changes: entry.changes ?? null,
      oldValues: entry.oldValues ?? null,
      newValues: entry.newValues ?? null,
      ipAddress: entry.ipAddress ?? null,
      requestId: entry.requestId ?? null,
    });
    if (recomputed !== entry.entryHash) {
      return { valid: false, checkedCount: checked, brokenEntryId: entry.id };
    }
    expectedPrev = entry.entryHash;
  }

  return { valid: true, checkedCount: checked, brokenEntryId: null };
}
