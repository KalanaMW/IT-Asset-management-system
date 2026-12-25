import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import prisma from '../utils/prisma';
import { logAudit, getRequestMeta } from '../utils/audit';


export interface AuthRequest extends Request {
  userId?: string;
  userRole?: string;
  departmentId?: string;
  accessibleDepartmentIds?: string[];
  departmentIds?: string[]; // For staff/admin viewing all assigned departments
}

function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (!secret) throw new Error('JWT_SECRET environment variable is not set');
  return secret;
}

export const JWT_ALGORITHM: jwt.Algorithm = 'HS256';
export const JWT_ISSUER = 'ims-api';
export const JWT_AUDIENCE = 'ims-web';
export const JWT_EXPIRY = '1h';

export interface VerifiedTokenPayload {
  userId: string;
  role?: string;
  departmentId?: string;
  tv: number;
}

export { getJwtSecret };

const NO_DEPARTMENT_ACCESS_ID = '__no_department_access__';

function asHeaderValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function setAllAssignedDepartments(req: AuthRequest, departmentIds: string[]) {
  req.departmentId = undefined;
  req.departmentIds = departmentIds.length > 0 ? departmentIds : [NO_DEPARTMENT_ACCESS_ID];
}

export function canAccessDepartment(req: AuthRequest, departmentId?: string | null, allowUnassigned = false): boolean {
  if (req.userRole === 'superadmin') return true;
  if (!departmentId) return allowUnassigned;
  if (req.departmentId) return departmentId === req.departmentId;
  if (req.departmentIds) return req.departmentIds.includes(departmentId);
  return false;
}

export const authMiddleware = async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const bearerToken = req.headers.authorization?.split(' ')[1];
    const cookieToken = req.cookies?.token as string | undefined;
    const token = bearerToken || cookieToken;
    if (!token) {
      void logAudit({ action: 'AUTH_DENIED_401', entityType: 'auth', entityId: req.originalUrl || req.path, changes: { reason: 'no_token' }, ...getRequestMeta(req) });
      return res.status(401).json({ error: 'No token provided' });
    }

    const decoded = jwt.verify(token, getJwtSecret(), {
      algorithms: [JWT_ALGORITHM],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    }) as VerifiedTokenPayload;

    if (typeof decoded.tv !== 'number') {
      return res.status(401).json({ error: 'Invalid token' });
    }

    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      select: {
        id: true,
        role: true,
        initialSetupComplete: true,
        tokenVersion: true,
        lockedUntil: true,
        adminDepartments: { select: { departmentId: true } },
        staffDepartments: { select: { departmentId: true } },
      },
    });

    if (!user) {
      void logAudit({ action: 'AUTH_DENIED_401', entityType: 'auth', entityId: decoded.userId || 'unknown', changes: { reason: 'user_not_found' }, ...getRequestMeta(req) });
      return res.status(401).json({ error: 'Invalid token' });
    }

    // Policy 4.3: Reject revoked tokens after logout, password change, or password reset
    const currentVersion = user.tokenVersion ?? 0;
    if (decoded.tv !== currentVersion) {
      return res.status(401).json({ error: 'Session has been revoked. Please log in again.' });
    }

    // Policy 4.4: Reject tokens belonging to currently locked accounts
    if (user.lockedUntil && user.lockedUntil > new Date()) {
      return res.status(401).json({ error: 'Account is temporarily locked' });
    }

    req.userId = user.id;
    req.userRole = user.role ?? 'staff';
    req.departmentId = undefined;
    req.departmentIds = undefined;
    req.accessibleDepartmentIds = undefined;

    if (user.role === 'superadmin' && !user.initialSetupComplete) {
      const isSetupRoute = req.originalUrl.startsWith('/api/auth/complete-initial-setup')
        || req.originalUrl.startsWith('/api/auth/me');
      if (!isSetupRoute) {
        void logAudit({ userId: user.id, actorRole: user.role, action: 'ACCESS_DENIED_403', entityType: 'auth', entityId: req.originalUrl || req.path, changes: { reason: 'setup_incomplete' }, ...getRequestMeta(req) });
        return res.status(403).json({ error: 'Complete initial setup before continuing' });
      }
    }

    // Superadmin sees all data across all departments (no department filter)
    if (req.userRole === 'superadmin') {
      req.departmentId = undefined;
    } else if (req.userRole === 'admin' || req.userRole === 'staff') {
      const assignedDepartmentIds = req.userRole === 'admin'
        ? user.adminDepartments.map(dept => dept.departmentId)
        : user.staffDepartments.map(dept => dept.departmentId);
      req.accessibleDepartmentIds = assignedDepartmentIds;

      const headerDeptId = asHeaderValue(req.headers['x-department-id']);
      if (headerDeptId && headerDeptId !== 'all-departments') {
        if (!assignedDepartmentIds.includes(headerDeptId)) {
          void logAudit({ userId: user.id, actorRole: req.userRole, departmentId: headerDeptId, action: 'ACCESS_DENIED_403', entityType: 'department', entityId: headerDeptId, changes: { reason: 'unassigned_department', path: req.originalUrl || req.path }, ...getRequestMeta(req) });
          return res.status(403).json({ error: 'Access denied for selected department' });
        }
        req.departmentId = headerDeptId;
      } else if (headerDeptId === 'all-departments') {
        setAllAssignedDepartments(req, assignedDepartmentIds);
      } else if (assignedDepartmentIds.length === 1) {
        req.departmentId = assignedDepartmentIds[0];
      } else {
        setAllAssignedDepartments(req, assignedDepartmentIds);
      }
    } else {
      void logAudit({ userId: user.id, actorRole: req.userRole, action: 'ACCESS_DENIED_403', entityType: 'auth', entityId: req.originalUrl || req.path, changes: { reason: 'unknown_role' }, ...getRequestMeta(req) });
      return res.status(403).json({ error: 'Access denied' });
    }
    next();
  } catch (error) {
    void logAudit({ action: 'AUTH_DENIED_401', entityType: 'auth', entityId: req.originalUrl || req.path, changes: { reason: 'invalid_token' }, ...getRequestMeta(req) });
    return res.status(401).json({ error: 'Invalid token' });
  }
};

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export const requireSpecificDepartmentForWrite = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (!WRITE_METHODS.has(req.method)) {
    return next();
  }

  // Allow if a specific dept is selected OR if the user has actual department assignments
  const hasDeptAccess =
    req.departmentId ||
    (req.departmentIds &&
      req.departmentIds.length > 0 &&
      !req.departmentIds.includes(NO_DEPARTMENT_ACCESS_ID));

  if ((req.userRole === 'admin' || req.userRole === 'staff') && !hasDeptAccess) {
    return res.status(403).json({
      error: 'Select a specific department before creating or modifying records',
    });
  }

  return next();
};

export const requireDepartmentScopedWriteAccess = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (!WRITE_METHODS.has(req.method)) {
    return next();
  }

  if (req.userRole === 'superadmin') {
    return res.status(403).json({
      error: 'Superadmin access is view and report only for this page',
    });
  }

  return requireSpecificDepartmentForWrite(req, res, next);
};

export const adminMiddleware = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (req.userRole === 'admin' || req.userRole === 'superadmin') {
    next();
  } else {
    void logAudit({
      userId: req.userId,
      actorRole: req.userRole,
      departmentId: req.departmentId ?? null,
      action: 'ACCESS_DENIED_403',
      entityType: 'admin_route',
      entityId: req.originalUrl || req.path,
      changes: { reason: 'admin_required' },
      ...getRequestMeta(req),
    });
    return res.status(403).json({ error: 'Access denied' });
  }
};

/**
 * Policy 7.1: Validate ?departmentId= query parameters on all read endpoints
 * against the caller's verified accessibleDepartmentIds so non-superadmin users
 * cannot pivot into unauthorized departments via query-string injection.
 */
export const requireDepartmentScopeOnRead = (req: AuthRequest, res: Response, next: NextFunction) => {
  if (req.userRole === 'superadmin') {
    return next();
  }

  const rawQueryDept = req.query.departmentId;
  const qDepartmentId = Array.isArray(rawQueryDept) ? String(rawQueryDept[0]) : (rawQueryDept as string | undefined);
  if (qDepartmentId && qDepartmentId.trim() !== '') {
    const allowed = req.accessibleDepartmentIds || (req.departmentId ? [req.departmentId] : []);
    if (!allowed.includes(qDepartmentId)) {
      return res.status(403).json({ error: 'Access denied for requested department' });
    }
  }

  return next();
};
