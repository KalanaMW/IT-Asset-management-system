import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import { jsonToCsv } from '../utils/csv';
import { logAudit, getRequestMeta } from '../utils/audit';

const router = Router();

const ALLOWED_EXPORT_TYPES = ['products', 'categories', 'locations', 'stock_movements'] as const;
type ExportType = typeof ALLOWED_EXPORT_TYPES[number];
const EXPORT_DOWNLOAD_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days (Policy 7.3)

/**
 * Policy 7.3: Generate export CSV strictly on the server from verified
 * department-scoped queries — never trust client-supplied csvData.
 */
async function generateScopedCsv(type: ExportType, departmentIds: string[]): Promise<string> {
  const deptWhere = { departmentId: { in: departmentIds } };
  let rows: any[] = [];

  if (type === 'products') {
    rows = await prisma.product.findMany({
      where: { ...deptWhere, pendingApproval: false, archivedAt: null },
      select: {
        id: true, sku: true, name: true, description: true, categoryId: true,
        unit: true, currentStock: true, lowStockThreshold: true,
        locationId: true, supplier: true, unitPrice: true, status: true,
        departmentId: true,
      },
    });
  } else if (type === 'categories') {
    rows = await prisma.category.findMany({
      where: deptWhere,
      select: { id: true, name: true, description: true, departmentId: true },
    });
  } else if (type === 'locations') {
    rows = await prisma.location.findMany({
      where: deptWhere,
      select: { id: true, name: true, type: true, parentId: true, notes: true, departmentId: true },
    });
  } else if (type === 'stock_movements') {
    rows = await prisma.stockMovement.findMany({
      where: deptWhere,
      select: {
        id: true, movementNo: true, movementType: true, status: true,
        remarks: true, departmentId: true, userId: true, createdAt: true,
      },
    });
  }

  return rows.length > 0 ? jsonToCsv(rows) : '';
}

// Create export request (admin only) — server-generated CSV, stripped from 201 response (Policy 7.3)
router.post('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'admin') {
      return res.status(403).json({ error: 'Only admin users can create export requests' });
    }

    const { type, label } = req.body;
    if (!type || !label) {
      return res.status(400).json({ error: 'Missing required fields (type, label)' });
    }
    if (!ALLOWED_EXPORT_TYPES.includes(type)) {
      return res.status(400).json({ error: `Invalid export type. Allowed: ${ALLOWED_EXPORT_TYPES.join(', ')}` });
    }

    // Policy 7.3: Enforce single-department export scope so ExportRequest.departmentId
    // maps 1-to-1 to the exported rows and download-time revocation checks cannot be bypassed
    const accessibleDepts = req.accessibleDepartmentIds || [];
    if (accessibleDepts.length === 0) {
      return res.status(403).json({ error: 'No assigned department available for export' });
    }
    let targetDepartmentId = req.departmentId;
    if (!targetDepartmentId) {
      if (accessibleDepts.length === 1) {
        targetDepartmentId = accessibleDepts[0];
      } else {
        return res.status(400).json({
          error: 'Select a specific department (X-Department-Id) before creating an export request',
        });
      }
    }
    if (!accessibleDepts.includes(targetDepartmentId)) {
      return res.status(403).json({ error: 'Access denied for selected department' });
    }

    // Policy 7.3: Ignore any client-supplied csvData and generate strictly server-side
    const serverCsvData = await generateScopedCsv(type as ExportType, [targetDepartmentId]);
    const sanitizedLabel = String(label).slice(0, 200);

    const exportRequest = await prisma.$transaction(async (tx) => {
      const created = await tx.exportRequest.create({
        data: {
          type,
          label: sanitizedLabel,
          csvData: serverCsvData,
          requestedBy: req.userId!,
          departmentId: targetDepartmentId,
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
        newValues: {
          type,
          label: sanitizedLabel,
          byteSize: Buffer.byteLength(serverCsvData, 'utf8'),
        },
        ...getRequestMeta(req),
        departmentId: targetDepartmentId,
        strict: true,
      }, tx);

      return created;
    });

    // Policy 7.3: Never echo raw csvData in creation response prior to superadmin approval
    const { csvData: _, ...sanitized } = exportRequest;
    res.status(201).json(sanitized);
  } catch (error) {
    next(error);
  }
});

// List export requests
router.get('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    let where: any = {};
    if (req.userRole === 'admin' || req.userRole === 'staff') {
      where = { requestedBy: req.userId };
    }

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

// Download CSV — re-verifies active role, active department membership, 7-day TTL, and no-store cache headers (Policy 7.3)
router.get('/:id/download', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const exportRequest = await prisma.exportRequest.findUnique({ where: { id: req.params.id } });
    if (!exportRequest) return res.status(404).json({ error: 'Export request not found' });

    if (req.userRole !== 'superadmin') {
      if (req.userRole !== 'admin' || exportRequest.requestedBy !== req.userId) {
        return res.status(403).json({ error: 'Access denied' });
      }
      // Policy 7.3: Re-verify caller still has active admin assignment to the export's department
      const activeDepts = req.accessibleDepartmentIds || [];
      if (exportRequest.departmentId && !activeDepts.includes(exportRequest.departmentId)) {
        return res.status(403).json({ error: 'Access denied: department assignment revoked' });
      }
    }

    if (exportRequest.status !== 'approved') {
      return res.status(400).json({ error: 'Export not yet approved' });
    }

    // Policy 7.3: Enforce 7-day download expiration window
    if (exportRequest.reviewedAt && Date.now() - new Date(exportRequest.reviewedAt).getTime() > EXPORT_DOWNLOAD_TTL_MS) {
      return res.status(410).json({ error: 'Approved export has expired (7-day limit). Submit a new export request.' });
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
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(exportRequest.csvData);
  } catch (error) {
    next(error);
  }
});

export default router;
