import crypto from 'crypto';
import { Router, Response, NextFunction } from 'express';
import type { MovementType, MovementStatus, ItemStatus } from '@prisma/client';
import prisma from '../utils/prisma';
import { AuthRequest, canAccessDepartment } from '../middleware/auth';
import { logAudit, getRequestMeta } from '../utils/audit';
import { csvToJson, jsonToCsv } from '../utils/csv';
import { SAFE_USER_SELECT } from '../utils/projections';
import { generateStockId, generateMovementNo, generateSku } from '../utils/idGenerator';
import { validateBody } from '../middleware/validate';
import {
  createStockMovementSchema,
  updateStockMovementSchema,
  reverseStockMovementSchema,
  cancelStockMovementSchema,
  csvImportSchema,
  MAX_MOVEMENT_QTY,
} from '../schemas/inventorySchemas';

const router = Router();

// Policy 5.4: Restrict direct inventory mutations to department admins
function requireAdminForDirectWrite(req: AuthRequest, res: Response, next: NextFunction) {
  if (req.userRole !== 'admin') {
    return res.status(403).json({ error: 'Only department admins may directly modify stock movements' });
  }
  return next();
}

const VALID_MOVEMENT_TYPES = ['stock_in', 'stock_out', 'adjustment', 'borrowed', 'returned', 'lost', 'found', 'transfer', 'moved_to_department', 'pre_deployment', 'post_deployment', 'repair_out', 'repair_return', 'damaged', 'defective', 'disposal', 'opening_stock'] as const;

const DEDUCTING_TYPES: MovementType[] = ['stock_out', 'damaged', 'defective', 'disposal', 'borrowed', 'lost', 'pre_deployment', 'repair_out'];
const ADDING_TYPES: MovementType[] = ['stock_in', 'returned', 'found', 'adjustment', 'opening_stock', 'post_deployment', 'repair_return'];
const NEUTRAL_TYPES: MovementType[] = ['transfer', 'moved_to_department'];
const STATUS_ONLY_TYPES: MovementType[] = [];
const RESTORING_TYPES: Partial<Record<MovementType, ItemStatus>> = { returned: 'borrowed', found: 'lost', post_deployment: 'deployed', repair_return: 'repair' };

function canViewMovement(req: AuthRequest, movement: { departmentId: string | null; toDepartmentId?: string | null }) {
  return canAccessDepartment(req, movement.departmentId, true)
    || canAccessDepartment(req, movement.toDepartmentId);
}

function canModifyMovement(req: AuthRequest, movement: { departmentId: string | null }) {
  return canAccessDepartment(req, movement.departmentId);
}

function stockDelta(type: MovementType, quantity: number): number {
  if (DEDUCTING_TYPES.includes(type)) return -quantity;
  if (NEUTRAL_TYPES.includes(type)) return 0;
  return quantity; // ADDING_TYPES
}

function reversalStatus(type: MovementType, stockDetail: any): ItemStatus | null {
  if (DEDUCTING_TYPES.includes(type)) return 'active';
  if (RESTORING_TYPES[type]) return RESTORING_TYPES[type]!;
  if (ADDING_TYPES.includes(type) && (stockDetail._count?.movementItems ?? 0) <= 1) return 'disposed';
  return null;
}

async function reverseMovementItem(tx: any, reversalId: string, item: any, movementType: MovementType, reason: string): Promise<void> {
  const stockDetail = item.stockDetail;
  if (!stockDetail) return;

  const delta = stockDelta(movementType, item.quantity);
  if (delta !== 0 && item.productId) {
    await tx.product.update({
      where: { id: item.productId },
      data: { currentStock: { increment: -delta } },
    });
  }

  const newStatus = reversalStatus(movementType, stockDetail);
  const restoreLocation = NEUTRAL_TYPES.includes(movementType) && item.fromLocationId;
  if (newStatus !== null || restoreLocation) {
    await tx.stockDetail.update({
      where: { id: item.stockDetailId },
      data: {
        ...(newStatus !== null ? { currentStatus: newStatus } : {}),
        ...(restoreLocation ? { currentLocationId: item.fromLocationId } : {}),
      },
    });
  }

  await tx.stockMovementItem.create({
    data: {
      movementId: reversalId,
      stockDetailId: item.stockDetailId,
      productId: item.productId,
      quantity: item.quantity,
      fromLocationId: item.toLocationId,
      toLocationId: item.fromLocationId,
      reason: reason || 'Reversal',
    },
  });
}

function incrementStockId(stockId: string): string {
  const match = stockId.match(/STK-(\d+)/);
  if (!match) return 'STK-000001';

  const nextNum = parseInt(match[1]) + 1;
  return `STK-${String(nextNum).padStart(6, '0')}`;
}

function incrementSku(sku: string): string {
  const match = sku.match(/SKU-(\d+)/);
  if (!match) return 'SKU-000001';

  const nextNum = parseInt(match[1]) + 1;
  return `SKU-${String(nextNum).padStart(6, '0')}`;
}

function validateStockMovementInput(body: {
  movementType?: string;
  items?: any[];
  toDepartmentId?: string;
  deploymentLatitude?: any;
  deploymentLongitude?: any;
}): void {
  const { movementType, items, toDepartmentId, deploymentLatitude, deploymentLongitude } = body;
  if (!movementType || !items || !Array.isArray(items) || items.length === 0) {
    throw Object.assign(new Error('movementType and items array are required'), { status: 400 });
  }
  if (movementType === 'moved_to_department' && !toDepartmentId) {
    throw Object.assign(new Error('toDepartmentId is required for moved_to_department'), { status: 400 });
  }
  if (movementType === 'moved_to_department' && items.some((item: any) => !item.toLocationId)) {
    throw Object.assign(new Error('New location is required for moved_to_department'), { status: 400 });
  }
  if (movementType === 'pre_deployment') {
    validateCoordinate(deploymentLatitude, 'deploymentLatitude', -90, 90);
    validateCoordinate(deploymentLongitude, 'deploymentLongitude', -180, 180);
  }
  if (!VALID_MOVEMENT_TYPES.includes(movementType as MovementType)) {
    throw Object.assign(new Error(`movementType must be one of: ${VALID_MOVEMENT_TYPES.join(', ')}`), { status: 400 });
  }
  if ((movementType === 'returned' || movementType === 'found') && items.some((item: any) => !item.stockDetailId && (!item.productId || item.quantity <= 0))) {
    throw Object.assign(new Error(`${movementType === 'returned' ? 'Returned' : 'Found'} movements must select an inventory item or enter a product quantity.`), { status: 400 });
  }
}

function validateCoordinate(value: unknown, field: string, min: number, max: number): void {
  if (value === undefined || value === null || value === '') return;
  const num = Number(value);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw Object.assign(new Error(`${field} must be between ${min} and ${max}`), { status: 400 });
  }
}

// Policy 5.2: Run stock availability verification inside prisma.$transaction(tx) to eliminate TOCTOU races
async function checkStockAvailability(tx: any, movementType: string, items: any[]): Promise<void> {
  if (!DEDUCTING_TYPES.includes(movementType as MovementType) && movementType !== 'adjustment') return;
  const requested: Record<string, number> = {};
  for (const item of items) {
    if (!item.productId || item.stockDetailId) continue;
    const qty = item.quantity || 1;
    const requestedQty = movementType === 'adjustment' ? Math.max(0, -qty) : qty;
    if (requestedQty > 0) {
      requested[item.productId] = (requested[item.productId] || 0) + requestedQty;
    }
  }
  for (const [productId, qty] of Object.entries(requested)) {
    // Policy 5.2: Acquire PostgreSQL row-level FOR UPDATE lock inside prisma.$transaction
    let lockedRow: { name: string; currentStock: number } | undefined;
    if (typeof tx.$queryRaw === 'function') {
      const rows = await tx.$queryRaw<Array<{ id: string; name: string; currentStock: number }>>`
        SELECT id, name, "currentStock" FROM "Product" WHERE id = ${productId} FOR UPDATE
      `;
      if (Array.isArray(rows) && rows.length > 0) lockedRow = rows[0];
    }
    const product = lockedRow ?? await tx.product.findUnique({ where: { id: productId }, select: { name: true, currentStock: true } });
    if (product && qty > product.currentStock) {
      throw Object.assign(new Error(`Cannot stock out ${qty} item(s) of "${product.name}". Only ${product.currentStock} item(s) available.`), { status: 400 });
    }
  }
}

// Policy 5.4: Verify every referenced product, stockDetail, and location belongs to the caller's department
async function verifyMovementItemOwnership(tx: any, req: AuthRequest, items: any[], movementType: string, toDepartmentId?: string): Promise<void> {
  for (const item of items) {
    if (item.productId && typeof tx.product?.findUnique === 'function') {
      const prod = await tx.product.findUnique({ where: { id: item.productId }, select: { id: true, departmentId: true } });
      if (!prod) throw Object.assign(new Error('Product not found'), { status: 404 });
      if (!canAccessDepartment(req, prod.departmentId)) {
        throw Object.assign(new Error('Access denied: product belongs to another department'), { status: 403 });
      }
    }
    if (item.stockDetailId && typeof tx.stockDetail?.findUnique === 'function') {
      const sd = await tx.stockDetail.findUnique({
        where: { id: item.stockDetailId },
        select: { id: true, product: { select: { departmentId: true } } },
      });
      if (sd?.product && !canAccessDepartment(req, sd.product.departmentId)) {
        throw Object.assign(new Error('Access denied: inventory item belongs to another department'), { status: 403 });
      }
    }
    if (item.fromLocationId && typeof tx.location?.findUnique === 'function') {
      const fromLoc = await tx.location.findUnique({ where: { id: item.fromLocationId }, select: { id: true, departmentId: true } });
      if (!fromLoc) throw Object.assign(new Error('Source location not found'), { status: 404 });
      if (!canAccessDepartment(req, fromLoc.departmentId)) {
        throw Object.assign(new Error('Access denied: source location belongs to another department'), { status: 403 });
      }
    }
    if (item.toLocationId && movementType !== 'moved_to_department' && typeof tx.location?.findUnique === 'function') {
      const toLoc = await tx.location.findUnique({ where: { id: item.toLocationId }, select: { id: true, departmentId: true } });
      if (!toLoc) throw Object.assign(new Error('Destination location not found'), { status: 404 });
      if (!canAccessDepartment(req, toLoc.departmentId)) {
        throw Object.assign(new Error('Access denied: destination location belongs to another department'), { status: 403 });
      }
    }
    if (movementType === 'moved_to_department' && item.toLocationId && toDepartmentId && typeof tx.location?.findUnique === 'function') {
      const destLoc = await tx.location.findUnique({ where: { id: item.toLocationId }, select: { departmentId: true } });
      if (!destLoc || destLoc.departmentId !== toDepartmentId) {
        throw Object.assign(new Error('New location must belong to the destination department.'), { status: 400 });
      }
    }
  }
}

// Get all stock movements
router.get('/', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const page = Math.max(1, parseInt(req.query.page as string) || 1);
    const limit = Math.min(Math.max(1, parseInt(req.query.limit as string) || 50), 200);
    const skip = (page - 1) * limit;
    const search = (req.query.search as string)?.trim();
    const movementType = req.query.movementType as string;
    const movementStatus = req.query.movementStatus as string;
    const qDepartmentId = req.query.departmentId as string;

    let deptFilter: any = {};
    if (req.departmentIds && req.departmentIds.length > 0) {
      deptFilter = { OR: [{ departmentId: { in: req.departmentIds } }, { toDepartmentId: { in: req.departmentIds } }, { departmentId: null }] };
    } else if ((req.userRole === 'staff' || req.userRole === 'admin') && req.departmentId) {
      deptFilter = { OR: [{ departmentId: req.departmentId }, { toDepartmentId: req.departmentId }, { departmentId: null }] };
    }
    if (qDepartmentId) {
      if (req.userRole !== 'superadmin' && !canAccessDepartment(req, qDepartmentId)) {
        return res.status(403).json({ error: 'Access denied for requested department' });
      }
      deptFilter = { ...deptFilter, departmentId: qDepartmentId };
    }

    let whereFilter: any = { ...deptFilter, items: { none: { product: { pendingApproval: true } } } };
    if (movementType) whereFilter.movementType = movementType;
    if (movementStatus) whereFilter.status = movementStatus;
    if (search) {
      whereFilter.OR = [
        { movementNo: { contains: search, mode: 'insensitive' } },
        { remarks: { contains: search, mode: 'insensitive' } },
        { items: { some: { product: { name: { contains: search, mode: 'insensitive' } } } } },
        { items: { some: { stockDetail: { stockId: { contains: search, mode: 'insensitive' } } } } },
      ];
    }

    const listInclude = {
      items: {
        include: {
          product: { select: { id: true, name: true, sku: true, unit: true } },
          stockDetail: { select: { id: true, stockId: true, serialNumber: true, assetTag: true, currentStatus: true } },
          fromLocation: { select: { id: true, name: true } },
          toLocation: { select: { id: true, name: true } },
        },
      },
      user: { select: { id: true, name: true } },
      department: { select: { id: true, name: true } },
      toDepartment: { select: { id: true, name: true } },
    };

    const [total, movements] = await Promise.all([
      prisma.stockMovement.count({ where: whereFilter }),
      prisma.stockMovement.findMany({ where: whereFilter, include: listInclude, orderBy: { createdAt: 'desc' }, skip, take: limit }),
    ]);

    res.json({ data: movements, total, page, limit });
  } catch (error) {
    next(error);
  }
});

// Get stock movement by ID
router.get('/:id', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const movement = await prisma.stockMovement.findUnique({
      where: { id: req.params.id },
      include: { items: { include: { product: true, stockDetail: true, fromLocation: true, toLocation: true } }, user: { select: SAFE_USER_SELECT }, department: true, toDepartment: true },
    });
    if (!movement) return res.status(404).json({ error: 'Stock movement not found' });

    if (!canViewMovement(req, movement)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.json(movement);
  } catch (error) {
    next(error);
  }
});

// Create stock movement with items (Policy 5.1, 5.2, 5.4)
router.post('/', requireAdminForDirectWrite, validateBody(createStockMovementSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const {
      movementType,
      remarks,
      items,
      toDepartmentId,
      deploymentSiteName,
      deploymentAddress,
      deploymentLatitude,
      deploymentLongitude,
      deployedToName,
      deploymentNotes,
    } = req.body;
    const userId = req.userId!;

    validateStockMovementInput(req.body);

    // Generate movement number
    const movementNo = await generateMovementNo();

    // Create movement header and items atomically with ownership & availability checks inside tx
    const result = await prisma.$transaction(async (tx) => {
      await verifyMovementItemOwnership(tx, req, items, movementType, toDepartmentId);
      await checkStockAvailability(tx, movementType, items);
      // Each processedItem = exactly 1 physical unit (qty always 1).
      // This ensures every StockDetail status is individually updated and
      // prevents the same unit being reused across rows within the transaction.
      const processedItems: Array<{
        stockDetailId: string; productId: string; quantity: number;
        fromLocationId: string | null; toLocationId: string | null; reason: string | null;
      }> = [];

      // Track IDs already committed in this transaction to avoid reuse.
      // Pre-seed with all explicitly specified stockDetailIds so random pickers never steal them.
      const usedIds = new Set<string>(
        items.filter((it: any) => it.stockDetailId).map((it: any) => it.stockDetailId)
      );
      const generatedStockIds = new Set<string>();
      const generatedSkus = new Set<string>();
      const departmentTransferTotals = new Map<string, { destinationProductId: string; quantity: number }>();

      const nextStockId = async () => {
        let stockId = await generateStockId();
        while (
          generatedStockIds.has(stockId) ||
          await tx.stockDetail.findUnique({ where: { stockId }, select: { id: true } })
        ) {
          stockId = incrementStockId(stockId);
        }
        generatedStockIds.add(stockId);
        return stockId;
      };

      const nextSku = async () => {
        let sku = await generateSku();
        while (
          generatedSkus.has(sku) ||
          await tx.product.findUnique({ where: { sku }, select: { id: true } })
        ) {
          sku = incrementSku(sku);
        }
        generatedSkus.add(sku);
        return sku;
      };

      const findOrCreateDestinationProduct = async (sourceProduct: any, toLocationId: string | null) => {
        if (!toDepartmentId) throw new Error('toDepartmentId is required for moved_to_department');

        let categoryId = sourceProduct.categoryId;
        if (sourceProduct.category) {
          let destinationCategory = await tx.category.findFirst({
            where: { name: sourceProduct.category.name, departmentId: toDepartmentId },
          });
          if (!destinationCategory) {
            destinationCategory = await tx.category.create({
              data: {
                name: sourceProduct.category.name,
                description: sourceProduct.category.description || null,
                departmentId: toDepartmentId,
              },
            });
          }
          categoryId = destinationCategory.id;
        }

        const existingDestinationProduct = await tx.product.findFirst({
          where: {
            name: sourceProduct.name,
            categoryId,
            departmentId: toDepartmentId,
          },
        });
        if (existingDestinationProduct) return existingDestinationProduct;

        return tx.product.create({
          data: {
            sku: await nextSku(),
            name: sourceProduct.name,
            description: sourceProduct.description,
            categoryId,
            departmentId: toDepartmentId,
            unit: sourceProduct.unit,
            currentStock: 0,
            lowStockThreshold: sourceProduct.lowStockThreshold,
            locationId: toLocationId,
            supplier: sourceProduct.supplier,
            unitPrice: sourceProduct.unitPrice,
            status: sourceProduct.status,
            expiryDate: sourceProduct.expiryDate,
            leadTimeDays: sourceProduct.leadTimeDays,
            notes: sourceProduct.notes,
            source: 'department_transfer',
          },
        });
      };

      const trackDepartmentTransfer = (sourceProductId: string, destinationProductId: string) => {
        const current = departmentTransferTotals.get(sourceProductId);
        departmentTransferTotals.set(sourceProductId, {
          destinationProductId,
          quantity: (current?.quantity ?? 0) + 1,
        });
      };

      const statusMap: Record<string, ItemStatus> = {
        stock_out: 'sold', damaged: 'damaged', disposal: 'disposed',
        borrowed: 'borrowed', lost: 'lost', pre_deployment: 'deployed', repair_out: 'repair', defective: 'defective',
      };

      for (const item of items) {
        const qty = item.quantity || 1;

        if (item.stockDetailId) {
          // Explicit unit selected by the user — always qty 1
          const existing = await tx.stockDetail.findUnique({
            where: { id: item.stockDetailId },
          });
          if (!existing || existing.productId !== item.productId) {
            throw new Error('Selected inventory item does not match the selected product.');
          }
          if (movementType !== 'found' && item.fromLocationId && existing.currentLocationId !== item.fromLocationId) {
            throw new Error('Selected inventory item is not in the source location.');
          }

          if (movementType === 'transfer') {
            if (existing.currentStatus !== 'active') {
              throw new Error('Cannot transfer an item that is not active in the source location.');
            }
            await tx.stockDetail.update({
              where: { id: item.stockDetailId },
              data: { currentLocationId: item.toLocationId || null },
            });
          } else if (movementType === 'moved_to_department') {
            if (existing.currentStatus !== 'active') {
              throw new Error('Only active inventory items can be transferred to another department.');
            }
            const sourceProduct = await tx.product.findUnique({
              where: { id: existing.productId },
              include: { category: true },
            });
            if (!sourceProduct) {
              throw new Error('Product not found for selected inventory item.');
            }
            if (item.toLocationId) {
              const toLocation = await tx.location.findUnique({ where: { id: item.toLocationId }, select: { departmentId: true } });
              if (!toLocation || toLocation.departmentId !== toDepartmentId) {
                throw new Error('New location must belong to the destination department.');
              }
            }
            const destinationProduct = await findOrCreateDestinationProduct(sourceProduct, item.toLocationId || null);
            await tx.stockDetail.update({
              where: { id: item.stockDetailId },
              data: {
                productId: destinationProduct.id,
                currentLocationId: item.toLocationId || null,
              },
            });
            trackDepartmentTransfer(sourceProduct.id, destinationProduct.id);
          } else if (RESTORING_TYPES[movementType as MovementType]) {
            const expectedStatus = RESTORING_TYPES[movementType as MovementType];
            if (existing.currentStatus !== expectedStatus) {
              const labelMap: Partial<Record<MovementType, string>> = { returned: 'Returned', post_deployment: 'Post Deployment', repair_return: 'Repair Return', found: 'Found' };
              throw new Error(`${labelMap[movementType as MovementType] ?? movementType} movements require an item currently marked ${expectedStatus}.`);
            }
            await tx.stockDetail.update({
              where: { id: item.stockDetailId },
              data: {
                currentStatus: 'active',
                currentLocationId: item.toLocationId || null,
              },
            });
          } else if (movementType === 'adjustment' && qty < 0) {
            if (existing.currentStatus !== 'active') {
              throw new Error('Cannot update item status. The selected item is not active.');
            }
            await tx.stockDetail.update({
              where: { id: item.stockDetailId },
              data: { currentStatus: 'sold', currentLocationId: item.toLocationId || null },
            });
          } else if (DEDUCTING_TYPES.includes(movementType as MovementType) || STATUS_ONLY_TYPES.includes(movementType as MovementType)) {
            if (existing.currentStatus !== 'active') {
              throw new Error('Cannot update item status. The selected item is not active in the source location.');
            }
            await tx.stockDetail.update({
              where: { id: item.stockDetailId },
              data: {
                currentStatus: statusMap[movementType] ?? 'sold',
                currentLocationId: item.toLocationId || (STATUS_ONLY_TYPES.includes(movementType as MovementType) ? existing.currentLocationId : null),
              },
            });
          }
          usedIds.add(item.stockDetailId);
          processedItems.push({
            stockDetailId: item.stockDetailId,
            productId: item.productId,
            // Policy 5.1: Only adjustment may record -1; all deducting/adding types strictly record +1
            quantity: STATUS_ONLY_TYPES.includes(movementType as MovementType) ? 0 : (movementType === 'adjustment' && qty < 0 ? -1 : 1),
            fromLocationId: item.fromLocationId || existing.currentLocationId || null,
            toLocationId: item.toLocationId || null,
            reason: item.reason || null,
          });
        } else if (item.productId) {
          const product = await tx.product.findUnique({ where: { id: item.productId }, include: { category: true } });

          if (movementType === 'transfer') {
            for (let i = 0; i < qty; i++) {
              const existing = await tx.stockDetail.findFirst({
                where: {
                  productId: item.productId,
                  currentStatus: 'active',
                  id: { notIn: [...usedIds] },
                  ...(item.fromLocationId ? { currentLocationId: item.fromLocationId } : {}),
                },
                orderBy: { createdAt: 'desc' },
              });
              if (!existing) {
                throw new Error(`Cannot transfer ${qty} item(s). Only ${i} active item(s) available in the source location.`);
              }
              await tx.stockDetail.update({
                where: { id: existing.id },
                data: { currentLocationId: item.toLocationId || null },
              });
              usedIds.add(existing.id);
              processedItems.push({
                stockDetailId: existing.id,
                productId: item.productId,
                quantity: STATUS_ONLY_TYPES.includes(movementType as MovementType) ? 0 : 1,
                fromLocationId: item.fromLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          } else if (movementType === 'moved_to_department') {
            if (!product) {
              throw new Error('Product not found.');
            }
            for (let i = 0; i < qty; i++) {
              const existing = await tx.stockDetail.findFirst({
                where: {
                  productId: item.productId,
                  currentStatus: 'active',
                  id: { notIn: [...usedIds] },
                  ...(item.fromLocationId ? { currentLocationId: item.fromLocationId } : {}),
                },
                orderBy: { createdAt: 'desc' },
              });
              if (!existing) {
                throw new Error(`Cannot transfer ${qty} item(s). Only ${i} active item(s) available in the source department.`);
              }
              if (item.toLocationId) {
                const toLocation = await tx.location.findUnique({ where: { id: item.toLocationId }, select: { departmentId: true } });
                if (!toLocation || toLocation.departmentId !== toDepartmentId) {
                  throw new Error('New location must belong to the destination department.');
                }
              }
              const destinationProduct = await findOrCreateDestinationProduct(product, item.toLocationId || null);
              await tx.stockDetail.update({
                where: { id: existing.id },
                data: {
                  productId: destinationProduct.id,
                  currentLocationId: item.toLocationId || null,
                },
              });
              trackDepartmentTransfer(product.id, destinationProduct.id);
              usedIds.add(existing.id);
              processedItems.push({
                stockDetailId: existing.id,
                productId: item.productId,
                quantity: 1,
                fromLocationId: item.fromLocationId || existing.currentLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          } else if (RESTORING_TYPES[movementType as MovementType]) {
            const expectedStatus = RESTORING_TYPES[movementType as MovementType];
            const movementLabel = movementType === 'returned' ? 'returned' : 'found';
            for (let i = 0; i < qty; i++) {
              const existing = await tx.stockDetail.findFirst({
                where: {
                  productId: item.productId,
                  currentStatus: expectedStatus!,
                  id: { notIn: [...usedIds] },
                },
                orderBy: { createdAt: 'desc' },
              });
              if (!existing) {
                throw new Error(`Cannot mark ${qty} item(s) as ${movementLabel}. Only ${i} ${expectedStatus} item(s) available for this product.`);
              }
              await tx.stockDetail.update({
                where: { id: existing.id },
                data: {
                  currentStatus: 'active',
                  currentLocationId: item.toLocationId || null,
                },
              });
              usedIds.add(existing.id);
              processedItems.push({
                stockDetailId: existing.id,
                productId: item.productId,
                quantity: 1,
                fromLocationId: item.fromLocationId || existing.currentLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          } else if (DEDUCTING_TYPES.includes(movementType as MovementType) || STATUS_ONLY_TYPES.includes(movementType as MovementType)) {
            // Find and mark exactly `qty` individual active units, skipping already-used ones
            for (let i = 0; i < qty; i++) {
              const existing = await tx.stockDetail.findFirst({
                where: {
                  productId: item.productId,
                  currentStatus: 'active',
                  id: { notIn: [...usedIds] },
                  ...(item.fromLocationId ? { currentLocationId: item.fromLocationId } : {}),
                },
                orderBy: { createdAt: 'desc' },
              });
              let unitId: string;
              if (existing) {
                unitId = existing.id;
                await tx.stockDetail.update({
                  where: { id: unitId },
                  data: {
                    currentStatus: statusMap[movementType] ?? 'sold',
                    currentLocationId: item.toLocationId || (STATUS_ONLY_TYPES.includes(movementType as MovementType) ? existing.currentLocationId : null),
                  },
                });
              } else {
                throw new Error(`Cannot stock out ${qty} item(s). Only ${i} active item(s) available.`);
              }
              usedIds.add(unitId);
              processedItems.push({
                stockDetailId: unitId,
                productId: item.productId,
                quantity: STATUS_ONLY_TYPES.includes(movementType as MovementType) ? 0 : 1,
                fromLocationId: item.fromLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          } else if (qty < 0 && movementType === 'adjustment') {
            // Negative adjustment — deduct |qty| existing active units
            const absQty = Math.abs(qty);
            for (let i = 0; i < absQty; i++) {
              const existing = await tx.stockDetail.findFirst({
                where: {
                  productId: item.productId,
                  currentStatus: 'active',
                  id: { notIn: [...usedIds] },
                  ...(item.fromLocationId ? { currentLocationId: item.fromLocationId } : {}),
                },
                orderBy: { createdAt: 'desc' },
              });
              let unitId: string;
              if (existing) {
                unitId = existing.id;
                await tx.stockDetail.update({
                  where: { id: unitId },
                  data: { currentStatus: 'sold', currentLocationId: item.toLocationId || null },
                });
              } else {
                throw new Error(`Cannot stock out ${absQty} item(s). Only ${i} active item(s) available.`);
              }
              usedIds.add(unitId);
              processedItems.push({
                stockDetailId: unitId,
                productId: item.productId,
                quantity: -1,
                fromLocationId: item.fromLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          } else {
            // Adding / neutral — create one new active StockDetail per unit
            for (let i = 0; i < qty; i++) {
              const stockId = await nextStockId();
              const newDetail = await tx.stockDetail.create({
                data: {
                  stockId,
                  productId: item.productId,
                  currentStatus: 'active',
                  currentLocationId: item.toLocationId || product?.locationId || null,
                },
              });
              usedIds.add(newDetail.id);
              processedItems.push({
                stockDetailId: newDetail.id,
                productId: item.productId,
                quantity: 1,
                fromLocationId: item.fromLocationId || null,
                toLocationId: item.toLocationId || null,
                reason: item.reason || null,
              });
            }
          }
        }
      }

      const movement = await tx.stockMovement.create({
        data: {
          movementNo,
          movementType: movementType as MovementType,
          status: 'pending',
          remarks: remarks || null,
          departmentId: req.departmentId || null,
          toDepartmentId: toDepartmentId || null,
          userId,
          items: {
            create: processedItems,
          },
        },
        include: { items: { include: { product: true, stockDetail: true } }, user: { select: SAFE_USER_SELECT }, department: true, toDepartment: true },
      });

      if (movementType === 'pre_deployment') {
        const latitudeValue = deploymentLatitude !== undefined && deploymentLatitude !== null && deploymentLatitude !== '' ? Number(deploymentLatitude) : null;
        const longitudeValue = deploymentLongitude !== undefined && deploymentLongitude !== null && deploymentLongitude !== '' ? Number(deploymentLongitude) : null;

        for (const item of processedItems) {
          const stockDetail = await tx.stockDetail.findUnique({
            where: { id: item.stockDetailId },
            select: { stockId: true, productId: true },
          });
          if (!stockDetail?.stockId) {
            throw new Error('Selected deployment item has no stock ID.');
          }

          await tx.deployedStock.create({
            data: {
              stockId: stockDetail.stockId,
              inventoryItemId: item.stockDetailId,
              productId: stockDetail.productId,
              deployedToName: deployedToName || null,
              deploymentSiteName: deploymentSiteName || null,
              deploymentAddress: deploymentAddress || null,
              deploymentLatitude: latitudeValue,
              deploymentLongitude: longitudeValue,
              notes: deploymentNotes || remarks || null,
              createdByUserId: userId,
            },
          });
        }
      }

      // Update currentStock for each affected product
      const productTotals = new Map<string, number>();
      for (const item of processedItems) {
        if (item.productId) {
          productTotals.set(item.productId, (productTotals.get(item.productId) ?? 0) + (item.quantity || 0));
        }
      }
      for (const [productId, totalQty] of productTotals) {
        const delta = stockDelta(movementType as MovementType, totalQty);
        await tx.product.update({
          where: { id: productId },
          data: { currentStock: { increment: delta } },
        });
      }

      for (const productId of productTotals.keys()) {
        const activeLocations = await tx.stockDetail.findMany({
          where: { productId, currentStatus: 'active' },
          distinct: ['currentLocationId'],
          select: { currentLocationId: true },
        });
        await tx.product.update({
          where: { id: productId },
          data: {
            locationId: activeLocations.length === 1 ? activeLocations[0].currentLocationId : null,
          },
        });
      }

      // For moved_to_department, move only the selected units into a destination product.
      if (movementType === 'moved_to_department' && toDepartmentId) {
        const destinationProductIds = new Set<string>();
        for (const [sourceProductId, transfer] of departmentTransferTotals) {
          destinationProductIds.add(transfer.destinationProductId);

          await tx.product.update({
            where: { id: sourceProductId },
            data: { currentStock: { decrement: transfer.quantity } },
          });
          await tx.product.update({
            where: { id: transfer.destinationProductId },
            data: { currentStock: { increment: transfer.quantity } },
          });

          const sourceLocations = await tx.stockDetail.findMany({
            where: { productId: sourceProductId, currentStatus: 'active' },
            distinct: ['currentLocationId'],
            select: { currentLocationId: true },
          });
          await tx.product.update({
            where: { id: sourceProductId },
            data: {
              locationId: sourceLocations.length === 1 ? sourceLocations[0].currentLocationId : null,
            },
          });
        }

        for (const destinationProductId of destinationProductIds) {
          const destinationLocations = await tx.stockDetail.findMany({
            where: { productId: destinationProductId, currentStatus: 'active' },
            distinct: ['currentLocationId'],
            select: { currentLocationId: true },
          });
          await tx.product.update({
            where: { id: destinationProductId },
            data: {
              locationId: destinationLocations.length === 1 ? destinationLocations[0].currentLocationId : null,
            },
          });
        }
      }

      return movement;
    });

    await logAudit({
      userId,
      action: movementType.toUpperCase(),
      entityType: 'stock_movement',
      entityId: result.id,
      changes: { movementNo, movementType, itemCount: items.length },
    });

    res.status(201).json(result);
  } catch (error: any) {
    if (error.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

// Update stock movement header — pending only; pending -> committed only (Policy 5.3)
router.put('/:id', requireAdminForDirectWrite, validateBody(updateStockMovementSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { status, remarks } = req.body;
    const movementId = req.params.id;

    const oldMovement = await prisma.stockMovement.findUnique({
      where: { id: movementId },
      include: { department: true },
    });

    if (!oldMovement) return res.status(404).json({ error: 'Stock movement not found' });
    if (!canModifyMovement(req, oldMovement)) return res.status(403).json({ error: 'Access denied' });

    if (oldMovement.status !== 'pending') {
      return res.status(409).json({ error: 'Only pending movements can be edited. Create a reversal to undo a committed movement.' });
    }

    // Policy 5.3: Only allow pending -> committed via PUT; cancellation requires DELETE /:id for stock rollback
    const allowedTransitions: MovementStatus[] = ['committed'];
    if (status !== undefined && status !== 'pending' && !allowedTransitions.includes(status as MovementStatus)) {
      return res.status(400).json({ error: 'Invalid status transition. Only committed is allowed via PUT; use DELETE /:id to cancel.' });
    }

    const updated = await prisma.stockMovement.update({
      where: { id: movementId },
      data: {
        ...(status !== undefined && { status: status as MovementStatus }),
        ...(remarks !== undefined && { remarks }),
      },
      include: { items: { include: { product: true, stockDetail: true } }, user: { select: SAFE_USER_SELECT }, department: true },
    });

    await logAudit({
      userId: req.userId!,
      action: 'UPDATE',
      entityType: 'stock_movement',
      entityId: movementId,
      changes: { status, remarks },
    });

    res.json(updated);
  } catch (error: any) {
    next(error);
  }
});

// Reverse a committed movement — atomic single-reversal lock (Policy 5.3)
router.post('/:id/reverse', requireAdminForDirectWrite, validateBody(reverseStockMovementSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const movement = await prisma.stockMovement.findUnique({
      where: { id: req.params.id },
      include: {
        items: {
          include: {
            stockDetail: { include: { _count: { select: { movementItems: true } } } },
          },
        },
        department: true,
      },
    });

    if (!movement) return res.status(404).json({ error: 'Stock movement not found' });
    if (!canModifyMovement(req, movement)) return res.status(403).json({ error: 'Access denied' });
    if (movement.status !== 'committed') {
      return res.status(409).json({ error: 'Only committed movements can be reversed.' });
    }
    if (movement.reversedByMovementId) {
      return res.status(409).json({ error: 'Movement has already been reversed.' });
    }

    const reason: string = req.body.reason || '';
    const movementType = movement.movementType;
    const reversalNo = await generateMovementNo();

    const reversal = await prisma.$transaction(async (tx) => {
      const rev = await tx.stockMovement.create({
        data: {
          movementNo: reversalNo,
          movementType: 'adjustment',
          status: 'committed',
          remarks: `Reversal of ${movement.movementNo ?? movement.id}${reason ? ': ' + reason : ''}`,
          departmentId: movement.departmentId,
          userId: req.userId!,
        },
      });

      // Atomic single-reversal guard prevents duplicate/concurrent reversals
      const lock = await tx.stockMovement.updateMany({
        where: { id: movement.id, status: 'committed', reversedByMovementId: null },
        data: { reversedByMovementId: rev.id },
      });
      if (lock.count !== 1) {
        throw Object.assign(new Error('Movement has already been reversed.'), { status: 409 });
      }

      for (const item of movement.items) {
        await reverseMovementItem(tx, rev.id, item, movementType, reason);
      }

      return rev;
    });

    await logAudit({
      userId: req.userId!,
      action: 'REVERSAL',
      entityType: 'stock_movement',
      entityId: movement.id,
      changes: { originalMovementNo: movement.movementNo, reversalMovementNo: reversalNo, reason },
    });

    res.status(201).json({ message: 'Movement reversed successfully', reversalMovementNo: reversalNo, reversalId: reversal.id });
  } catch (error: any) {
    if (error?.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

// Delete stock movement (Policy 5.4: admin only)
router.delete('/:id', requireAdminForDirectWrite, validateBody(cancelStockMovementSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const movement = await prisma.stockMovement.findUnique({
      where: { id: req.params.id },
      include: {
        items: {
          include: {
            stockDetail: {
              include: { _count: { select: { movementItems: true } } },
            },
          },
        },
        department: true,
      },
    });

    if (!movement) return res.status(404).json({ error: 'Stock movement not found' });
    if (!canModifyMovement(req, movement)) return res.status(403).json({ error: 'Access denied' });
    if (movement.status !== 'pending') {
      return res.status(409).json({ error: 'Only pending movements can be cancelled. Use POST /:id/reverse for committed movements.' });
    }

    const movementType = movement.movementType;
    const reason = (req.body?.reason as string) || '';

    // Sum quantities per product across all items
    const productTotals = new Map<string, number>();
    for (const item of movement.items) {
      if (item.productId) {
        productTotals.set(item.productId, (productTotals.get(item.productId) ?? 0) + item.quantity);
      }
    }

    // StockDetails that only exist for this movement (count = 1) should be disposed.
    const orphanedDetailIds = movement.items
      .filter(item => item.stockDetail?._count?.movementItems === 1)
      .map(item => item.stockDetailId);

    await prisma.$transaction(async (tx) => {
      // Reverse the stock delta for each affected product
      for (const [productId, totalQty] of productTotals) {
        const reverseDelta = -stockDelta(movementType, totalQty);
        await tx.product.update({
          where: { id: productId },
          data: { currentStock: { increment: reverseDelta } },
        });
      }

      // Soft-dispose orphaned StockDetails instead of hard-deleting
      if (orphanedDetailIds.length > 0) {
        await tx.stockDetail.updateMany({
          where: { id: { in: orphanedDetailIds } },
          data: { currentStatus: 'disposed' },
        });
      }

      // Cancel the movement (keep for audit trail)
      await tx.stockMovement.update({
        where: { id: req.params.id },
        data: {
          status: 'cancelled',
          remarks: [movement.remarks, reason ? `Cancelled: ${reason}` : 'Cancelled'].filter(Boolean).join(' | '),
        },
      });
    });

    await logAudit({
      userId: req.userId!,
      action: 'CANCEL',
      entityType: 'stock_movement',
      entityId: req.params.id,
      changes: { reason, movementType, affectedProducts: productTotals.size, disposedStockDetails: orphanedDetailIds.length },
    });

    res.json({ message: 'Stock movement cancelled' });
  } catch (error: any) {
    next(error);
  }
});

// Export stock movements as CSV — Policy 7.3: superadmin only
router.get('/export/csv', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'superadmin') {
      return res.status(403).json({
        error: 'Direct CSV export requires superadmin role. Submit an export request via /api/export-requests.',
      });
    }
    const qDepartmentId = req.query.departmentId as string | undefined;
    const movements = await prisma.stockMovement.findMany({
      where: qDepartmentId ? { departmentId: qDepartmentId } : {},
      select: {
        id: true,
        movementNo: true,
        movementType: true,
        status: true,
        remarks: true,
        departmentId: true,
        userId: true,
        createdAt: true,
      },
    });

    const csv = jsonToCsv(movements);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="stock-movements.csv"');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(csv);
  } catch (error) {
    next(error);
  }
});

// Import stock movements from CSV — strict row validation, forced pending status, department ownership (Policy 5.1 & 5.5)
router.post('/import/csv', requireAdminForDirectWrite, validateBody(csvImportSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    // Policy 5.7: Verify upload-side SHA-256 manifest from csv_corrector.py when supplied
    if (req.body.manifestSha256) {
      const uploadedDigest = crypto.createHash('sha256').update(req.body.csv, 'utf8').digest('hex');
      if (uploadedDigest !== req.body.manifestSha256.toLowerCase()) {
        return res.status(400).json({
          error: 'CSV upload integrity check failed: SHA-256 manifest mismatch',
        });
      }
    }

    const rows = csvToJson<Record<string, string>>(req.body.csv);
    if (rows.length === 0) {
      return res.status(400).json({ error: 'CSV contains no data rows' });
    }
    if (rows.length > 5000) {
      return res.status(400).json({ error: 'CSV import exceeds maximum 5,000 rows' });
    }

    const created = [];
    const errors = [];

    for (let i = 0; i < rows.length; i++) {
      try {
        const row = rows[i];
        const rawType = (row.movementType || '').trim();
        if (!VALID_MOVEMENT_TYPES.includes(rawType as MovementType)) {
          throw new Error(`Invalid movementType "${rawType}"`);
        }
        if (row.status && row.status.trim() !== '' && row.status.trim() !== 'pending') {
          throw new Error('CSV stock movement imports must start in pending status (cannot force committed/cancelled)');
        }
        const productId = (row.productId || '').trim();
        if (!productId) {
          throw new Error('productId is required (header-only orphan movements are prohibited)');
        }
        const qty = Number(row.quantity);
        if (!Number.isInteger(qty) || qty === 0 || Math.abs(qty) > MAX_MOVEMENT_QTY) {
          throw new Error(`quantity must be a non-zero integer within [-${MAX_MOVEMENT_QTY}, ${MAX_MOVEMENT_QTY}]`);
        }
        if (rawType !== 'adjustment' && qty < 1) {
          throw new Error(`quantity must be a positive integer for ${rawType}`);
        }

        const product = await prisma.product.findUnique({ where: { id: productId }, select: { id: true, departmentId: true } });
        if (!product) throw new Error(`Product not found: ${productId}`);
        if (!canAccessDepartment(req, product.departmentId)) {
          throw new Error('Access denied: product belongs to another department');
        }

        const movementNo = await generateMovementNo();
        const movement = await prisma.stockMovement.create({
          data: {
            movementNo,
            movementType: rawType as MovementType,
            status: 'pending',
            remarks: row.remarks || row.reason || null,
            departmentId: req.departmentId,
            userId: req.userId!,
          },
        });
        created.push(movement);

        await logAudit({
          userId: req.userId,
          action: movement.movementType.toUpperCase(),
          entityType: 'stock_movement',
          entityId: movement.id,
          newValues: { movementNo: movement.movementNo, movementType: movement.movementType, status: movement.status, productId, quantity: qty },
          changes: { movementType: movement.movementType, productId, quantity: qty },
          ...getRequestMeta(req),
          strict: true,
        });
      } catch (err: unknown) {
        errors.push({ row: i + 1, error: err instanceof Error ? err.message : String(err) });
      }
    }

    if (created.length === 0 && errors.length > 0) {
      return res.status(400).json({
        created: 0,
        errors,
        error: `All ${errors.length} CSV row(s) failed validation`,
      });
    }

    res.json({
      created: created.length,
      errors: errors,
      message: `Imported ${created.length} stock movements${errors.length > 0 ? ` with ${errors.length} errors` : ''}`,
    });
  } catch (error) {
    next(error);
  }
});

export default router;
