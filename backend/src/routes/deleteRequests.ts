import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest, adminMiddleware } from '../middleware/auth';
import { listRequests } from '../utils/routeHelpers';
import { logAudit, getRequestMeta } from '../utils/audit';

const router = Router();

// Submit delete request (staff)
router.post('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { entityType, entityId, entityName, reason } = req.body;

    if (!entityType || !entityId || !entityName) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const deleteRequest = await prisma.$transaction(async (tx) => {
      const created = await tx.deleteRequest.create({
        data: {
          requestedBy: req.userId!,
          entityType,
          entityId,
          entityName,
          reason: reason || '',
          status: 'pending',
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'DELETE_REQUEST_CREATE',
        entityType: 'delete_request',
        entityId: created.id,
        newValues: { entityType, entityId, entityName, reason: reason || '' },
        ...getRequestMeta(req),
        strict: true,
      }, tx);

      return created;
    });

    res.status(201).json(deleteRequest);
  } catch (error) {
    next(error);
  }
});

// List delete requests (admin sees all, staff sees own)
router.get('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  const status = req.query.status as string;
  let where: any = status ? { status } : {};
  if (req.userRole === 'staff') where = { ...where, requestedBy: req.userId };
  await listRequests(res, next, prisma.deleteRequest, where, {
    requester: { select: { id: true, name: true, email: true } },
    reviewer: { select: { id: true, name: true, email: true } },
  }, req.query);
});

// Approve delete request (admin only)
router.patch('/:id/approve', authMiddleware, adminMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const deleteRequest = await prisma.deleteRequest.findUnique({
      where: { id: req.params.id },
    });

    if (!deleteRequest) {
      return res.status(404).json({ error: 'Delete request not found' });
    }

    if (!['product', 'category', 'location', 'floor_plan'].includes(deleteRequest.entityType)) {
      return res.status(400).json({ error: 'Invalid entity type' });
    }

    const updated = await prisma.$transaction(async (tx) => {
      // Execute the actual deletion based on entityType
      switch (deleteRequest.entityType) {
        case 'product':
          await tx.product.update({
            where: { id: deleteRequest.entityId },
            data: { archivedAt: new Date(), archivedBy: req.userId ?? null },
          });
          break;
        case 'category':
          await tx.category.delete({ where: { id: deleteRequest.entityId } });
          break;
        case 'location':
          await tx.location.delete({ where: { id: deleteRequest.entityId } });
          break;
        case 'floor_plan':
          await tx.floorPlan.delete({ where: { id: deleteRequest.entityId } });
          break;
      }

      // Update delete request status
      const reviewed = await tx.deleteRequest.update({
        where: { id: req.params.id },
        data: {
          status: 'approved',
          reviewedBy: req.userId,
          reviewedAt: new Date(),
        },
        include: {
          requester: { select: { id: true, name: true, email: true } },
          reviewer: { select: { id: true, name: true, email: true } },
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'DELETE_REQUEST_APPROVE',
        entityType: 'delete_request',
        entityId: deleteRequest.id,
        oldValues: {
          status: deleteRequest.status,
          entityType: deleteRequest.entityType,
          entityId: deleteRequest.entityId,
          entityName: deleteRequest.entityName,
        },
        newValues: { status: 'approved', reviewedBy: req.userId },
        ...getRequestMeta(req),
        strict: true,
      }, tx);

      return reviewed;
    });

    res.json(updated);
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.status(404).json({ error: 'Entity not found' });
    }
    next(error);
  }
});

// Reject delete request (admin only)
router.patch('/:id/reject', authMiddleware, adminMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { reason } = req.body;

    const deleteRequest = await prisma.deleteRequest.findUnique({
      where: { id: req.params.id },
    });

    if (!deleteRequest) {
      return res.status(404).json({ error: 'Delete request not found' });
    }

    const updated = await prisma.$transaction(async (tx) => {
      const reviewed = await tx.deleteRequest.update({
        where: { id: req.params.id },
        data: {
          status: 'rejected',
          reviewedBy: req.userId,
          reviewedAt: new Date(),
          reason,
        },
        include: {
          requester: { select: { id: true, name: true, email: true } },
          reviewer: { select: { id: true, name: true, email: true } },
        },
      });

      await logAudit({
        userId: req.userId,
        action: 'DELETE_REQUEST_REJECT',
        entityType: 'delete_request',
        entityId: deleteRequest.id,
        oldValues: { status: deleteRequest.status },
        newValues: { status: 'rejected', reason: reason ?? null, reviewedBy: req.userId },
        ...getRequestMeta(req),
        strict: true,
      }, tx);

      return reviewed;
    });

    res.json(updated);
  } catch (error: any) {
    if (error.code === 'P2025') {
      return res.status(404).json({ error: 'Delete request not found' });
    }
    next(error);
  }
});

export default router;
