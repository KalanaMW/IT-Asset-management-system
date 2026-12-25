import crypto from 'crypto';
import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { AuthRequest } from '../middleware/auth';
import { logAudit, getRequestMeta } from '../utils/audit';
import { listRequests } from '../utils/routeHelpers';
import { generateSku, generateStockId, generateMovementNo } from '../utils/idGenerator';
import { validateBody } from '../middleware/validate';
import { approveImportRequestSchema, rejectImportRequestSchema } from '../schemas/inventorySchemas';

const router = Router();

interface StagedProductRow {
  sku?: string;
  name: string;
  description: string | null;
  categoryId: string;
  locationId: string | null;
  departmentId: string | null;
  unit: string;
  currentStock: number;
  lowStockThreshold: number;
  supplier: string | null;
  unitPrice: number | null;
  status: string;
  expiryDate: string | null;
  leadTimeDays: number | null;
  notes: string | null;
  csvImportId: string | null;
}

/**
 * Policy 5.5 & Policy 6.1/6.4: Fail-closed expiration of overdue import requests
 * with fail-closed transactional audit logging.
 */
export async function expireOverdueRequests(): Promise<number> {
  const now = new Date();
  const overdue = await prisma.importRequest.findMany({
    where: { status: 'pending', expiresAt: { lte: now } },
    select: { id: true, productIds: true, departmentId: true },
  });
  if (overdue.length === 0) return 0;

  await prisma.$transaction(async (tx) => {
    await tx.importRequest.updateMany({
      where: { id: { in: overdue.map(r => r.id) }, status: 'pending' },
      data: {
        status: 'expired',
        reviewedAt: now,
        stagedPayload: null,
        notes: 'Expired without superadmin approval after 30 days (fail-closed)',
      },
    });

    const pendingProductIds = overdue.flatMap(r => r.productIds);
    if (pendingProductIds.length > 0) {
      await tx.product.updateMany({
        where: { id: { in: pendingProductIds }, pendingApproval: true },
        data: { archivedAt: now },
      });
    }

    for (const item of overdue) {
      await logAudit({
        userId: null,
        actorRole: 'system',
        departmentId: item.departmentId ?? null,
        action: 'IMPORT_EXPIRE',
        entityType: 'import_request',
        entityId: item.id,
        oldValues: { status: 'pending' },
        newValues: {
          status: 'expired',
          productCount: item.productIds.length,
          notes: 'Expired without superadmin approval after 30 days (fail-closed)',
        },
        strict: true,
      }, tx);
    }
  });

  return overdue.length;
}

// GET / — list requests
router.get('/', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    await expireOverdueRequests();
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

// PATCH /:id/approve — superadmin only, strict Zod validation, atomic SHA-256 verification & strict transactional audit (Policy 5.1, 5.4, 5.5, 6.1, 6.4)
router.patch('/:id/approve', validateBody(approveImportRequestSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can approve requests' });
    }

    const request = await prisma.importRequest.findUnique({ where: { id: req.params.id } });
    if (!request) return res.status(404).json({ error: 'Request not found' });
    if (request.status !== 'pending') {
      return res.status(409).json({ error: `Request is already ${request.status}` });
    }

    const now = new Date();
    if (request.expiresAt <= now) {
      await prisma.importRequest.updateMany({
        where: { id: request.id, status: 'pending' },
        data: { status: 'expired', reviewedAt: now, stagedPayload: null, notes: 'Expired prior to approval' },
      });
      return res.status(400).json({ error: 'Import request has expired and cannot be approved' });
    }

    // Policy 5.5: Verify SHA-256 digest of staged CSV payload before materializing live rows
    let stagedRows: StagedProductRow[] = [];
    if (request.stagedPayload) {
      const actualDigest = crypto.createHash('sha256').update(request.stagedPayload, 'utf8').digest('hex');
      if (!request.payloadSha256 || actualDigest !== request.payloadSha256) {
        return res.status(409).json({
          error: 'Staged import payload integrity check failed (SHA-256 mismatch). Approval aborted.',
        });
      }
      stagedRows = JSON.parse(request.stagedPayload) as StagedProductRow[];
    }

    const updated = await prisma.$transaction(async (tx) => {
      // Atomic state transition guard prevents concurrent double-approval
      const claimed = await tx.importRequest.updateMany({
        where: { id: request.id, status: 'pending' },
        data: { status: 'approved', reviewedBy: req.userId, reviewedAt: now },
      });
      if (claimed.count !== 1) {
        throw Object.assign(new Error('Request was already reviewed concurrently'), { status: 409 });
      }

      const materializedProductIds: string[] = [...request.productIds];

      if (stagedRows.length > 0) {
        for (const row of stagedRows) {
          let sku = row.sku?.trim() || '';
          if (!sku) {
            sku = await generateSku();
          } else {
            const duplicate = await tx.product.findUnique({ where: { sku }, select: { id: true } });
            if (duplicate) sku = await generateSku();
          }

          const createdProduct = await tx.product.create({
            data: {
              sku,
              name: row.name,
              description: row.description,
              categoryId: row.categoryId,
              locationId: row.locationId,
              departmentId: row.departmentId,
              unit: row.unit || 'pcs',
              currentStock: row.currentStock,
              lowStockThreshold: row.lowStockThreshold,
              supplier: row.supplier,
              unitPrice: row.unitPrice,
              status: (row.status || 'active') as any,
              expiryDate: row.expiryDate ? new Date(row.expiryDate) : null,
              leadTimeDays: row.leadTimeDays,
              notes: row.notes,
              source: 'csv_import',
              csvImportId: row.csvImportId,
              pendingApproval: false,
            },
          });

          materializedProductIds.push(createdProduct.id);

          if (row.currentStock > 0) {
            const movementNo = await generateMovementNo();
            const stockDetails = [];
            for (let i = 0; i < row.currentStock; i++) {
              const stockId = await generateStockId();
              const detail = await tx.stockDetail.create({
                data: {
                  stockId,
                  productId: createdProduct.id,
                  currentStatus: 'active',
                  currentLocationId: row.locationId || null,
                },
              });
              stockDetails.push(detail);
            }
            await tx.stockMovement.create({
              data: {
                movementNo,
                movementType: 'opening_stock',
                status: 'committed',
                remarks: 'Opening stock (approved CSV import)',
                departmentId: row.departmentId || null,
                userId: request.submittedBy,
                items: {
                  create: stockDetails.map(detail => ({
                    stockDetailId: detail.id,
                    productId: createdProduct.id,
                    quantity: 1,
                    fromLocationId: null,
                    toLocationId: row.locationId || null,
                    reason: 'Opening stock',
                  })),
                },
              },
            });
          }
        }
      }

      // Activate legacy pending productIds atomically
      if (request.productIds.length > 0) {
        await tx.product.updateMany({
          where: { id: { in: request.productIds }, pendingApproval: true },
          data: { pendingApproval: false },
        });
      }

      const finalized = await tx.importRequest.update({
        where: { id: request.id },
        data: { productIds: materializedProductIds, stagedPayload: null },
      });

      await logAudit({
        userId: req.userId,
        action: 'APPROVE',
        entityType: 'import_request',
        entityId: req.params.id,
        oldValues: { status: request.status },
        newValues: { status: 'approved', productCount: materializedProductIds.length },
        changes: { productCount: materializedProductIds.length },
        ...getRequestMeta(req),
        departmentId: request.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);

      return finalized;
    });

    res.json(updated);
  } catch (error: any) {
    if (error?.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

// PATCH /:id/reject — superadmin only, strict Zod validation, non-destructive staging discard & strict transactional audit (Policy 5.1, 5.4, 5.5, 6.1, 6.4)
router.patch('/:id/reject', validateBody(rejectImportRequestSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can reject requests' });
    }
    const request = await prisma.importRequest.findUnique({ where: { id: req.params.id } });
    if (!request) return res.status(404).json({ error: 'Request not found' });
    if (request.status !== 'pending') {
      return res.status(409).json({ error: `Request is already ${request.status}` });
    }

    const { reason } = req.body;
    const now = new Date();
    let archivedCount = 0;

    await prisma.$transaction(async (tx) => {
      const claimed = await tx.importRequest.updateMany({
        where: { id: req.params.id, status: 'pending' },
        data: {
          status: 'rejected',
          reviewedBy: req.userId,
          reviewedAt: now,
          stagedPayload: null,
          notes: reason || null,
        },
      });
      if (claimed.count !== 1) {
        throw Object.assign(new Error('Request was already reviewed concurrently'), { status: 409 });
      }

      // Policy 5.5: Never hard-delete live historical products/movements; only soft-archive unapproved rows
      if (request.productIds.length > 0) {
        const archived = await tx.product.updateMany({
          where: { id: { in: request.productIds }, pendingApproval: true },
          data: { archivedAt: now, archivedBy: req.userId ?? null },
        });
        archivedCount = archived.count;
      }

      await logAudit({
        userId: req.userId,
        action: 'REJECT',
        entityType: 'import_request',
        entityId: req.params.id,
        oldValues: { status: request.status },
        newValues: { status: 'rejected', archivedPendingProductCount: archivedCount, reason: reason || null },
        changes: { archivedPendingProductCount: archivedCount, reason: reason || null },
        ...getRequestMeta(req),
        departmentId: request.departmentId ?? req.departmentId ?? null,
        strict: true,
      }, tx);
    });

    res.json({ message: `Rejected import request (discarded staging payload; archived ${archivedCount} unapproved product(s))` });
  } catch (error: any) {
    if (error?.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

export default router;
