import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import { logAudit, getRequestMeta } from '../utils/audit';

const router = Router();

// Create export request (admin only)
router.post('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'admin') {
      return res.status(403).json({ error: 'Only admin users can create export requests' });
    }

    const { type, label, csvData } = req.body;
    if (!type || !label || !csvData) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const exportRequest = await prisma.$transaction(async (tx) => {
      const created = await tx.exportRequest.create({
        data: {
          type,
          label,
          csvData,
          requestedBy: req.userId!,
          departmentId: req.departmentId || null,
          status: 'pending',
        },
        include: {
          requester: { select: { id: true, name: true, email: true } },
          department: { select: { id: true, name: true } },
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'EXPORT_REQUEST_CREATE',
        entityType: 'export_request',
        entityId: created.id,
        newValues: { type, label, byteSize: Buffer.byteLength(String(csvData), 'utf8') },
        ...getRequestMeta(req),
        departmentId: req.departmentId || null,
        strict: true,
      }, tx);

      return created;
    });

    res.status(201).json(exportRequest);
  } catch (error) {
    next(error);
  }
});

// List export requests
router.get('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    let where: any = {};
    if (req.userRole === 'admin') {
      where = { requestedBy: req.userId };
    } else if (req.userRole === 'staff') {
      where = { requestedBy: req.userId };
    }
    // superadmin sees all

    const page = Math.max(1, parseInt(req.query.page as string) || 1);
    const limit = Math.min(Math.max(1, parseInt(req.query.limit as string) || 50), 200);
    const skip = (page - 1) * limit;

    const [total, requests] = await Promise.all([
      prisma.exportRequest.count({ where }),
      prisma.exportRequest.findMany({
        where,
        include: {
          requester: { select: { id: true, name: true, email: true } },
          department: { select: { id: true, name: true } },
          reviewer: { select: { id: true, name: true, email: true } },
        },
        orderBy: { createdAt: 'desc' },
        skip,
        take: limit,
      }),
    ]);

    // Strip csvData from list (only send on download)
    const sanitized = requests.map(({ csvData: _, ...r }) => r);
    res.json({ data: sanitized, total, page, limit });
  } catch (error) {
    next(error);
  }
});

// Approve (superadmin only)
router.patch('/:id/approve', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can approve export requests' });
    }

    const exportRequest = await prisma.exportRequest.findUnique({ where: { id: req.params.id } });
    if (!exportRequest) return res.status(404).json({ error: 'Export request not found' });
    if (exportRequest.status !== 'pending') {
      return res.status(400).json({ error: 'Request already reviewed' });
    }

    const updated = await prisma.$transaction(async (tx) => {
      const reviewed = await tx.exportRequest.update({
        where: { id: req.params.id },
        data: { status: 'approved', reviewedBy: req.userId, reviewedAt: new Date() },
        include: {
          requester: { select: { id: true, name: true, email: true } },
          reviewer: { select: { id: true, name: true, email: true } },
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'EXPORT_REQUEST_APPROVE',
        entityType: 'export_request',
        entityId: exportRequest.id,
        oldValues: { status: exportRequest.status },
        newValues: { status: 'approved', reviewedBy: req.userId },
        ...getRequestMeta(req),
        departmentId: exportRequest.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);

      return reviewed;
    });

    const { csvData: _, ...sanitized } = updated;
    res.json(sanitized);
  } catch (error) {
    next(error);
  }
});

// Reject (superadmin only)
router.patch('/:id/reject', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can reject export requests' });
    }

    const { rejectionReason } = req.body;
    const exportRequest = await prisma.exportRequest.findUnique({ where: { id: req.params.id } });
    if (!exportRequest) return res.status(404).json({ error: 'Export request not found' });
    if (exportRequest.status !== 'pending') {
      return res.status(400).json({ error: 'Request already reviewed' });
    }

    const updated = await prisma.$transaction(async (tx) => {
      const reviewed = await tx.exportRequest.update({
        where: { id: req.params.id },
        data: { status: 'rejected', rejectionReason: rejectionReason || null, reviewedBy: req.userId, reviewedAt: new Date() },
        include: {
          requester: { select: { id: true, name: true, email: true } },
          reviewer: { select: { id: true, name: true, email: true } },
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'EXPORT_REQUEST_REJECT',
        entityType: 'export_request',
        entityId: exportRequest.id,
        oldValues: { status: exportRequest.status },
        newValues: { status: 'rejected', rejectionReason: rejectionReason || null, reviewedBy: req.userId },
        ...getRequestMeta(req),
        departmentId: exportRequest.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);

      return reviewed;
    });

    const { csvData: _, ...sanitized } = updated;
    res.json(sanitized);
  } catch (error) {
    next(error);
  }
});

// Download CSV (approved only, requester or superadmin)
router.get('/:id/download', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const exportRequest = await prisma.exportRequest.findUnique({ where: { id: req.params.id } });
    if (!exportRequest) return res.status(404).json({ error: 'Export request not found' });

    if (req.userRole !== 'superadmin' && exportRequest.requestedBy !== req.userId) {
      return res.status(403).json({ error: 'Access denied' });
    }

    if (exportRequest.status !== 'approved') {
      return res.status(400).json({ error: 'Export not yet approved' });
    }

    const filename = `${exportRequest.type}-export-${exportRequest.id.slice(0, 8)}.csv`;

    // Policy 6.1 & 6.4: Strictly audit every export download before streaming data
    await logAudit({
      userId: req.userId,
      action: 'EXPORT_DOWNLOAD',
      entityType: 'export_request',
      entityId: exportRequest.id,
      newValues: { type: exportRequest.type, label: exportRequest.label, filename },
      ...getRequestMeta(req),
      departmentId: exportRequest.departmentId ?? req.departmentId ?? null,
      strict: true,
    });

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(exportRequest.csvData);
  } catch (error) {
    next(error);
  }
});

export default router;
