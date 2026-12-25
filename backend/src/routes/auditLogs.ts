import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { AuthRequest, adminMiddleware } from '../middleware/auth';
import { verifyAuditLogChain } from '../utils/audit';

const router = Router();

// GET /api/audit-logs/verify-chain — superadmin only (Policy 6.5)
router.get('/verify-chain', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can verify audit log integrity' });
    }
    const result = await verifyAuditLogChain();
    res.json(result);
  } catch (error) {
    next(error);
  }
});

// GET /api/audit-logs — read-only, department-scoped for admin, global for superadmin (Policy 6.6)
router.get('/', adminMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const {
      entityType,
      entityId,
      action,
      userId,
      limit = '100',
      page = '1',
    } = req.query as Record<string, string>;

    const take = Math.min(Number.parseInt(limit) || 100, 500);
    const skip = (Math.max(Number.parseInt(page) || 1, 1) - 1) * take;

    const where: Record<string, unknown> = {
      ...(entityType ? { entityType } : {}),
      ...(entityId ? { entityId } : {}),
      ...(action ? { action } : {}),
      ...(userId ? { userId } : {}),
    };

    // Enforce department scoping for department admins (Policy 6.6)
    if (req.userRole === 'admin') {
      const allowedDepts = req.departmentId
        ? [req.departmentId]
        : (req.accessibleDepartmentIds && req.accessibleDepartmentIds.length > 0
          ? req.accessibleDepartmentIds
          : ['__no_department_access__']);
      where.departmentId = { in: allowedDepts };
    }

    const [total, logs] = await Promise.all([
      prisma.auditLog.count({ where }),
      prisma.auditLog.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        take,
        skip,
      }),
    ]);

    const userIds = [...new Set(logs.map(l => l.userId).filter(Boolean))] as string[];
    const userMap: Record<string, { id: string; name: string; email: string }> = {};
    if (userIds.length) {
      const users = await prisma.user.findMany({
        where: { id: { in: userIds } },
        select: { id: true, name: true, email: true },
      });
      for (const u of users) userMap[u.id] = u;
    }

    const data = logs.map(log => ({
      ...log,
      user: log.userId ? (userMap[log.userId] ?? null) : null,
    }));

    res.json({ data, total, page: Math.max(Number.parseInt(page) || 1, 1), limit: take });
  } catch (error) {
    next(error);
  }
});

export default router;
