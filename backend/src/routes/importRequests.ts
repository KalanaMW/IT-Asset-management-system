import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { AuthRequest } from '../middleware/auth';
import { logAudit, getRequestMeta } from '../utils/audit';
import { listRequests } from '../utils/routeHelpers';

const router = Router();

const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

async function autoApproveExpired() {
  const now = new Date();
  const expired = await prisma.importRequest.findMany({
    where: { status: 'pending', expiresAt: { lte: now } },
    select: { id: true, productIds: true, departmentId: true },
  });
  if (expired.length === 0) return;
  const allProductIds = expired.flatMap(r => r.productIds);
  await prisma.$transaction(async (tx) => {
    if (allProductIds.length > 0) {
      await tx.product.updateMany({
        where: { id: { in: allProductIds } },
        data: { pendingApproval: false },
      });
    }
    await tx.importRequest.updateMany({
      where: { id: { in: expired.map(r => r.id) } },
      data: { status: 'approved', reviewedAt: now, notes: 'Auto-approved after 30 days' },
    });
    for (const item of expired) {
      await logAudit({
        userId: null,
        actorRole: 'system',
        departmentId: item.departmentId ?? null,
        action: 'IMPORT_AUTO_APPROVE',
        entityType: 'import_request',
        entityId: item.id,
        oldValues: { status: 'pending' },
        newValues: { status: 'approved', productCount: item.productIds.length, notes: 'Auto-approved after 30 days' },
        strict: true,
      }, tx);
    }
  });
}

// GET / — list requests
router.get('/', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    await autoApproveExpired();
  } catch (error) {
    return next(error);
  }
  let where: any = {};
  if (req.userRole === 'admin') {
    where = req.departmentIds && req.departmentIds.length > 0
      ? { departmentId: { in: req.departmentIds } }
      : { departmentId: req.departmentId };
  } else if (req.userRole === 'staff') {
    where = { submittedBy: req.userId };
  }
  await listRequests(res, next, prisma.importRequest, where, {
    submitter: { select: { id: true, name: true, email: true } },
    department: { select: { id: true, name: true } },
    reviewer: { select: { id: true, name: true } },
  }, req.query);
});

// GET /:id — single request
router.get('/:id', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const request = await prisma.importRequest.findUnique({
      where: { id: req.params.id },
      include: {
        submitter: { select: { id: true, name: true, email: true } },
        department: { select: { id: true, name: true } },
        reviewer: { select: { id: true, name: true } },
      },
    });
    if (!request) return res.status(404).json({ error: 'Request not found' });

    if (req.userRole === 'admin') {
      const allowedDepartmentIds = req.departmentId ? [req.departmentId] : req.departmentIds || [];
      if (!request.departmentId || !allowedDepartmentIds.includes(request.departmentId)) {
        return res.status(403).json({ error: 'Access denied' });
      }
    } else if (req.userRole === 'staff' && request.submittedBy !== req.userId) {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.json(request);
  } catch (error) {
    next(error);
  }
});

// PATCH /:id/approve — superadmin only
router.patch('/:id/approve', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can approve requests' });
    }
    const request = await prisma.importRequest.findUnique({ where: { id: req.params.id } });
    if (!request) return res.status(404).json({ error: 'Request not found' });
    if (request.status !== 'pending') {
      return res.status(400).json({ error: `Request is already ${request.status}` });
    }

    const updated = await prisma.$transaction(async (tx) => {
      // Make imported products visible in the main app
      if (request.productIds.length > 0) {
        await tx.product.updateMany({
          where: { id: { in: request.productIds } },
          data: { pendingApproval: false },
        });
      }

      const reviewed = await tx.importRequest.update({
        where: { id: req.params.id },
        data: { status: 'approved', reviewedBy: req.userId, reviewedAt: new Date() },
      });

      await logAudit({
        userId: req.userId,
        action: 'APPROVE',
        entityType: 'import_request',
        entityId: req.params.id,
        oldValues: { status: request.status },
        newValues: { status: 'approved', productCount: request.productIds.length },
        ...getRequestMeta(req),
        departmentId: request.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);

      return reviewed;
    });

    res.json(updated);
  } catch (error) {
    next(error);
  }
});

// PATCH /:id/reject — superadmin only, deletes the products
router.patch('/:id/reject', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can reject requests' });
    }
    const request = await prisma.importRequest.findUnique({ where: { id: req.params.id } });
    if (!request) return res.status(404).json({ error: 'Request not found' });
    if (request.status !== 'pending') {
      return res.status(400).json({ error: `Request is already ${request.status}` });
    }

    const { reason } = req.body;
    const productIds = request.productIds;

    // Delete associated data in order: movement items → movements → stock details → products
    await prisma.$transaction(async (tx) => {
      const movements = await tx.stockMovement.findMany({
        where: { items: { some: { productId: { in: productIds } } } },
        select: { id: true },
      });
      const movementIds = movements.map(m => m.id);

      await tx.stockMovementItem.deleteMany({ where: { productId: { in: productIds } } });
      if (movementIds.length > 0) {
        await tx.stockMovement.deleteMany({ where: { id: { in: movementIds } } });
      }
      await tx.stockDetail.deleteMany({ where: { productId: { in: productIds } } });
      await tx.product.deleteMany({ where: { id: { in: productIds } } });

      await tx.importRequest.update({
        where: { id: req.params.id },
        data: {
          status: 'rejected',
          reviewedBy: req.userId,
          reviewedAt: new Date(),
          notes: reason || null,
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'REJECT',
        entityType: 'import_request',
        entityId: req.params.id,
        oldValues: { status: request.status },
        newValues: { status: 'rejected', deletedProductCount: productIds.length, reason: reason || null },
        ...getRequestMeta(req),
        departmentId: request.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);
    });

    res.json({ message: `Rejected and deleted ${productIds.length} products` });
  } catch (error) {
    next(error);
  }
});

export default router;
