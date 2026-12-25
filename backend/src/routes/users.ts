import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import { logAudit, getRequestMeta } from '../utils/audit';

const router = Router();

const USER_SELECT = {
  id: true,
  name: true,
  email: true,
  role: true,
  departmentId: true,
  adminDepartments: {
    select: {
      departmentId: true,
      department: { select: { id: true, name: true, description: true } },
    },
  },
  staffDepartments: {
    select: {
      departmentId: true,
      department: { select: { id: true, name: true, description: true } },
    },
  },
  createdAt: true,
};

function assignedStaffWhere(departmentIds: string[]) {
  return {
    role: 'staff',
    staffDepartments: {
      some: { departmentId: { in: departmentIds } },
    },
  };
}

function adminCanManageUser(targetUser: any, departmentIds: string[]) {
  return targetUser.role === 'staff'
    && targetUser.staffDepartments.some((dept: { departmentId: string }) => departmentIds.includes(dept.departmentId));
}

/**
 * Policy 7.4: Strip unrelated department assignments from user directory responses
 * so a department admin only sees shared department memberships.
 */
function scopeUserDepartmentsForAdmin(user: any, allowedDeptIds: string[]) {
  return {
    ...user,
    adminDepartments: (user.adminDepartments || []).filter((d: any) => allowedDeptIds.includes(d.departmentId)),
    staffDepartments: (user.staffDepartments || []).filter((d: any) => allowedDeptIds.includes(d.departmentId)),
  };
}

function buildUserUpdates(
  body: { name?: string; email?: string; role?: string; departmentId?: string },
  targetId: string,
  requesterId: string,
  requesterRole: string,
  departmentIds: string[],
  existing: { role: string },
): Record<string, any> {
  const { name, email, role, departmentId } = body;
  const updates: Record<string, any> = {};
  if (name) updates.name = name;
  if (email) updates.email = email;
  if (role && ['admin', 'staff'].includes(role)) {
    if (targetId === requesterId) throw Object.assign(new Error('Cannot change your own role'), { status: 400 });
    if (requesterRole === 'admin' && role !== existing.role) throw Object.assign(new Error('Admins cannot change user roles'), { status: 403 });
    updates.role = role;
  }
  if (departmentId !== undefined) {
    if (requesterRole === 'admin' && departmentId && !departmentIds.includes(departmentId)) {
      throw Object.assign(new Error('Access denied for selected department'), { status: 403 });
    }
    updates.departmentId = departmentId;
  }
  return updates;
}

// List users — Policy 7.4: block ?role= override for admins & strip unrelated department assignments
router.get('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (!req.userRole || !['admin', 'superadmin'].includes(req.userRole)) {
      return res.status(403).json({ error: 'Only admins can view users' });
    }

    const departmentIds = req.accessibleDepartmentIds || [];
    const roleFilter = (req.query.role as string)?.trim();

    // Policy 7.4: Department admins cannot override role filter to enumerate admins or superadmins
    if (req.userRole === 'admin' && roleFilter && roleFilter !== 'staff') {
      return res.status(403).json({ error: 'Department admins can only list staff assigned to their departments' });
    }

    const whereClause = req.userRole === 'superadmin' ? {} : assignedStaffWhere(departmentIds);

    const page = Math.max(1, parseInt(req.query.page as string) || 1);
    const limit = Math.min(Math.max(1, parseInt(req.query.limit as string) || 50), 200);
    const skip = (page - 1) * limit;
    const search = (req.query.search as string)?.trim();

    const fieldFilter: any = { ...whereClause };
    if (search) fieldFilter.OR = [{ name: { contains: search, mode: 'insensitive' } }, { email: { contains: search, mode: 'insensitive' } }];
    if (req.userRole === 'superadmin' && roleFilter) {
      fieldFilter.role = roleFilter;
    }

    const [total, users] = await Promise.all([
      prisma.user.count({ where: fieldFilter }),
      prisma.user.findMany({ where: fieldFilter, select: USER_SELECT, orderBy: { createdAt: 'desc' }, skip, take: limit }),
    ]);

    const scopedUsers = req.userRole === 'admin'
      ? users.map(u => scopeUserDepartmentsForAdmin(u, departmentIds))
      : users;

    res.setHeader('Cache-Control', 'no-store');
    res.json({ data: scopedUsers, total, page, limit });
  } catch (error) {
    next(error);
  }
});

// Get single user — Policy 7.4: uniform 403 anti-enumeration for non-superadmin lookups
router.get('/:id', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.params.id },
      select: USER_SELECT,
    });

    if (req.userRole === 'superadmin') {
      if (!user) return res.status(404).json({ error: 'User not found' });
      res.setHeader('Cache-Control', 'no-store');
      return res.json(user);
    }

    if (req.userId === req.params.id) {
      if (!user) return res.status(404).json({ error: 'User not found' });
      res.setHeader('Cache-Control', 'no-store');
      return res.json(user);
    }

    // Policy 7.4: Return identical 403 whether user ID is non-existent or belongs to another department
    const departmentIds = req.accessibleDepartmentIds || [];
    if (!user || req.userRole !== 'admin' || !adminCanManageUser(user, departmentIds)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.setHeader('Cache-Control', 'no-store');
    res.json(scopeUserDepartmentsForAdmin(user, departmentIds));
  } catch (error) {
    next(error);
  }
});

// Update user (admin/superadmin only, cannot change own role)
router.patch('/:id', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (!req.userRole || !['admin', 'superadmin'].includes(req.userRole)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const existing = await prisma.user.findUnique({ where: { id: req.params.id }, select: USER_SELECT });
    if (!existing) {
      return req.userRole === 'superadmin'
        ? res.status(404).json({ error: 'User not found' })
        : res.status(403).json({ error: 'Access denied' });
    }

    const departmentIds = req.accessibleDepartmentIds || [];
    if (req.userRole === 'admin' && !adminCanManageUser(existing, departmentIds)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const updates = buildUserUpdates(req.body, req.params.id, req.userId!, req.userRole, departmentIds, existing);
    const user = await prisma.$transaction(async (tx) => {
      const updated = await tx.user.update({ where: { id: req.params.id }, data: updates, select: USER_SELECT });
      await logAudit({
        userId: req.userId,
        action: 'USER_UPDATE',
        entityType: 'user',
        entityId: existing.id,
        oldValues: {
          name: existing.name,
          email: existing.email,
          role: existing.role,
          departmentId: existing.departmentId,
        },
        newValues: updates,
        ...getRequestMeta(req),
        departmentId: existing.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);
      return updated;
    });
    res.json(req.userRole === 'admin' ? scopeUserDepartmentsForAdmin(user, departmentIds) : user);
  } catch (error: any) {
    if (error.status) return res.status(error.status).json({ error: error.message });
    if (error.code === 'P2002') return res.status(400).json({ error: 'Email already exists' });
    next(error);
  }
});

// Delete user (admin/superadmin only, cannot delete self)
router.delete('/:id', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (!req.userRole || !['admin', 'superadmin'].includes(req.userRole)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    if (req.params.id === req.userId) {
      return res.status(400).json({ error: 'Cannot delete your own account' });
    }

    const target = await prisma.user.findUnique({
      where: { id: req.params.id },
      select: USER_SELECT,
    });
    if (!target) {
      return req.userRole === 'superadmin'
        ? res.status(404).json({ error: 'User not found' })
        : res.status(403).json({ error: 'Access denied' });
    }

    const departmentIds = req.accessibleDepartmentIds || [];
    if (req.userRole === 'admin' && !adminCanManageUser(target, departmentIds)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    await prisma.$transaction(async (tx) => {
      await tx.user.delete({ where: { id: req.params.id } });
      await logAudit({
        userId: req.userId,
        action: 'USER_DELETE',
        entityType: 'user',
        entityId: target.id,
        oldValues: {
          name: target.name,
          email: target.email,
          role: target.role,
          departmentId: target.departmentId,
        },
        ...getRequestMeta(req),
        departmentId: target.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);
    });
    res.json({ message: 'User deleted' });
  } catch (error) {
    next(error);
  }
});

export default router;
