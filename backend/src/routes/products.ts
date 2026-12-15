import crypto from 'crypto';
import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { AuthRequest, canAccessDepartment } from '../middleware/auth';
import { logAudit } from '../utils/audit';
import { csvToJson, jsonToCsv } from '../utils/csv';
import { generateStockId, generateMovementNo, generateSku, generateRequestNo } from '../utils/idGenerator';
import { validateBody } from '../middleware/validate';
import {
  createProductSchema,
  updateProductSchema,
  bulkProductsSchema,
  VALID_PRODUCT_STATUSES,
  MAX_STOCK_QTY,
  MAX_UNIT_PRICE,
} from '../schemas/inventorySchemas';

// Policy 5.4: Restrict direct product mutations to department admins
function requireAdminForDirectWrite(req: AuthRequest, res: Response, next: NextFunction) {
  if (req.userRole !== 'admin') {
    return res.status(403).json({ error: 'Only department admins may directly create or modify products' });
  }
  return next();
}

function padCsvNumber(n: number): string {
  return String(n).padStart(6, '0');
}

function formatCsvRangeId(start: number, end: number): string {
  return `csv-${padCsvNumber(start)}-${padCsvNumber(end)}`;
}

async function allocateCsvRange(count: number): Promise<{ csvImportId: string; startNumber: number }> {
  return prisma.$transaction(async (tx) => {
    const counter = await tx.importCounter.upsert({
      where: { name: 'product_csv_import' },
      create: { name: 'product_csv_import', nextNumber: 1 },
      update: {},
    });
    const startNumber = counter.nextNumber;
    await tx.importCounter.update({
      where: { name: 'product_csv_import' },
      data: { nextNumber: startNumber + count },
    });
    return { csvImportId: formatCsvRangeId(startNumber, startNumber + count - 1), startNumber };
  });
}

const router = Router();

interface HttpError extends Error { status: number; }

interface ProductWriteBody {
  sku?: string;
  name?: string;
  description?: string | null;
  categoryId?: string;
  locationId?: string | null;
  unit?: string;
  currentStock?: number | string;
  lowStockThreshold?: number | string;
  supplier?: string | null;
  unitPrice?: number | string | null;
  status?: string;
  expiryDate?: string | null;
  leadTimeDays?: number | string | null;
  notes?: string | null;
}

function validateProductWrite(body: ProductWriteBody, isCreate: boolean): string | null {
  if (isCreate && (typeof body.name !== 'string' || !body.name.trim())) return 'name is required';
  if (body.name !== undefined && (typeof body.name !== 'string' || body.name.length > 200)) return 'name must be a string under 200 characters';
  if (typeof body.categoryId !== 'string' || !body.categoryId.trim()) return 'categoryId is required';
  if (body.currentStock !== undefined && (Number.isNaN(Number(body.currentStock)) || Number(body.currentStock) < 0)) return 'currentStock must be a non-negative number';
  if (body.lowStockThreshold !== undefined && (Number.isNaN(Number(body.lowStockThreshold)) || Number(body.lowStockThreshold) < 0)) return 'lowStockThreshold must be a non-negative number';
  if (body.unitPrice !== undefined && body.unitPrice !== null && body.unitPrice !== '' && Number.isNaN(Number(body.unitPrice))) return 'unitPrice must be a number';
  return null;
}

async function attachLiveProductLocations(products: any[]) {
  const productIds = products.map(product => product.id).filter(Boolean);
  if (productIds.length === 0) return products;

  const activeStockDetails = await prisma.stockDetail.findMany({
    where: {
      productId: { in: productIds },
      currentStatus: 'active',
    },
    select: {
      productId: true,
      currentLocationId: true,
      currentLocation: true,
    },
  });

  const locationsByProduct = new Map<string, Map<string, any>>();
  for (const detail of activeStockDetails) {
    const locationKey = detail.currentLocationId || '__unassigned__';
    if (!locationsByProduct.has(detail.productId)) {
      locationsByProduct.set(detail.productId, new Map());
    }
    locationsByProduct.get(detail.productId)!.set(locationKey, detail.currentLocation);
  }

  return products.map(product => {
    const activeLocations = locationsByProduct.get(product.id);
    if (!activeLocations) return product;

    if (activeLocations.size === 1) {
      const [[locationId, location]] = Array.from(activeLocations.entries());
      return {
        ...product,
        locationId: locationId === '__unassigned__' ? null : locationId,
        location,
      };
    }

    return { ...product, locationId: null, location: null };
  });
}

async function createOpeningStockForProduct(product: any, quantity: number, locationId: string | null, req: AuthRequest, db: any = prisma) {
  if (quantity <= 0) return;

  const movementNo = await generateMovementNo();
  const stockDetails = [];

  for (let i = 0; i < quantity; i++) {
    const stockId = await generateStockId();
    const detail = await db.stockDetail.create({
      data: {
        stockId,
        productId: product.id,
        currentStatus: 'active',
        currentLocationId: locationId || null,
      },
    });
    stockDetails.push(detail);
  }

  await db.stockMovement.create({
    data: {
      movementNo,
      movementType: 'opening_stock',
      status: 'committed',
      remarks: 'Opening stock',
      departmentId: req.departmentId || null,
      userId: req.userId!,
      items: {
        create: stockDetails.map((detail) => ({
          stockDetailId: detail.id,
          productId: product.id,
          quantity: 1,
          fromLocationId: null,
          toLocationId: locationId || null,
          reason: 'Opening stock',
        })),
      },
    },
  });
}

async function createDepartmentTransferMovement(
  product: any,
  fromDepartmentId: string | null,
  toDepartmentId: string,
  userId: string,
) {
  const movementNo = await generateMovementNo();
  const stockDetails = await prisma.stockDetail.findMany({ where: { productId: product.id } });
  if (stockDetails.length === 0) return;

  await prisma.stockMovement.create({
    data: {
      movementNo,
      movementType: 'moved_to_department',
      status: 'committed',
      remarks: `CSV re-import: department corrected`,
      departmentId: fromDepartmentId || null,
      toDepartmentId,
      userId,
      items: {
        create: stockDetails.map((detail) => ({
          stockDetailId: detail.id,
          productId: product.id,
          quantity: 1,
          reason: 'Department correction via CSV re-import',
        })),
      },
    },
  });

  // Clear old-department locations from all items so they don't remain linked to stale locations
  await prisma.stockDetail.updateMany({
    where: { productId: product.id },
    data: { currentLocationId: null },
  });
}

async function resolveImportLocationId(row: any, req: AuthRequest) {
  const rawLocation = row.locationId || row.LocationID || row.locationID || row.location || row.Location;
  const locationValue = typeof rawLocation === 'string' ? rawLocation.trim() : rawLocation;

  if (!locationValue) return null;

  const location = await prisma.location.findFirst({
    where: {
      OR: [
        { id: locationValue },
        { name: { equals: locationValue, mode: 'insensitive' } },
      ],
      ...(req.departmentId ? { departmentId: req.departmentId } : {}),
    },
  });

  if (!location) {
    throw new Error(`Location not found: ${locationValue}`);
  }

  return location.id;
}

async function resolveImportCategoryId(row: any, req: AuthRequest) {
  const rawCategory = row.categoryId || row.CategoryID || row.categoryID || row.category || row.Category;
  const categoryValue = typeof rawCategory === 'string' ? rawCategory.trim() : rawCategory;

  if (!categoryValue) {
    throw new Error('Category is required');
  }

  const category = await prisma.category.findFirst({
    where: {
      OR: [
        { id: categoryValue },
        { name: { equals: categoryValue, mode: 'insensitive' } },
      ],
      ...(req.departmentId ? { departmentId: req.departmentId } : {}),
    },
  });

  if (!category) {
    throw new Error(`Category not found: ${categoryValue}`);
  }

  return category.id;
}

function buildProductBaseFilter(req: AuthRequest, includeArchived = false): Record<string, any> {
  const archiveFilter = includeArchived ? {} : { archivedAt: null };
  if (req.departmentIds && req.departmentIds.length > 0) {
    return { pendingApproval: false, ...archiveFilter, OR: [{ departmentId: { in: req.departmentIds } }, { departmentId: null }] };
  }
  if (req.departmentId) {
    return { pendingApproval: false, ...archiveFilter, departmentId: req.departmentId };
  }
  return { pendingApproval: false, ...archiveFilter };
}

function applyDataQualityFilter(where: any, dataQuality: string): void {
  const now = new Date();
  const in30 = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
  if (dataQuality === 'missing-location' || dataQuality === 'incomplete') {
    where.AND = [...(where.AND || []), {
      OR: [
        { locationId: null },
        { location: { name: { contains: 'unassigned', mode: 'insensitive' } } },
      ],
    }];
  } else if (dataQuality === 'no-threshold') {
    where.lowStockThreshold = 0;
  } else if (dataQuality === 'expiry-expired') {
    where.expiryDate = { lt: now };
    where.status = 'active';
  } else if (dataQuality === 'expiry-soon') {
    where.expiryDate = { gte: now, lte: in30 };
  } else if (dataQuality === 'discontinued-with-stock') {
    where.status = { in: ['discontinued', 'obsolete'] };
    where.AND = [...(where.AND || []), { currentStock: { gt: 0 } }];
  } else if (dataQuality === 'missing-price') {
    where.unitPrice = null;
  }
}

function applyPriceStatusFilter(where: any, priceStatus: string): void {
  if (priceStatus === 'with-price') where.unitPrice = { gt: 0 };
  else if (priceStatus === 'zero-price') where.unitPrice = 0;
  else if (priceStatus === 'missing-price') where.unitPrice = null;
  else if (priceStatus === 'high-price') where.unitPrice = { gte: 10000 };
  else if (priceStatus === 'low-price') where.unitPrice = { gt: 0, lt: 10000 };
}

function applyDateAddedFilter(where: any, dateAdded: string): void {
  const now = new Date();
  const d = (ms: number) => new Date(now.getTime() - ms);
  const DAY = 86_400_000;
  if (dateAdded === 'today') where.createdAt = { gte: d(DAY) };
  else if (dateAdded === 'yesterday') where.createdAt = { gte: d(2 * DAY), lt: d(DAY) };
  else if (dateAdded === 'last-week') where.createdAt = { gte: d(30 * DAY), lt: d(7 * DAY) };
  else if (dateAdded === 'last-month') where.createdAt = { gte: d(90 * DAY), lt: d(30 * DAY) };
  else if (dateAdded === 'this-year') where.createdAt = { gte: d(365 * DAY), lt: d(90 * DAY) };
  else if (dateAdded === 'older-1-year') where.createdAt = { lt: d(365 * DAY) };
}

function applyProductQueryFilters(base: Record<string, any>, query: Record<string, string | undefined>): Record<string, any> {
  const where: any = { ...base };
  const { search, categoryId, locationId, status, unit, source, csvImportId, stockStatus, departmentId, dataQuality, priceStatus, dateAdded } = query;
  if (departmentId && !base.departmentId) where.departmentId = departmentId;
  if (search) where.AND = [...(where.AND || []), { OR: [{ name: { contains: search, mode: 'insensitive' } }, { sku: { contains: search, mode: 'insensitive' } }] }];
  if (categoryId) where.categoryId = categoryId;
  if (locationId === '__UNASSIGNED__') {
    where.AND = [...(where.AND || []), {
      OR: [
        { locationId: null },
        { location: { name: { contains: 'unassigned', mode: 'insensitive' } } },
      ],
    }];
  }
  else if (locationId) where.locationId = locationId;
  if (status) where.status = status;
  if (unit) where.unit = unit;
  if (source) where.source = source;
  if (csvImportId) where.csvImportId = csvImportId;
  if (stockStatus === 'out-of-stock') where.currentStock = 0;
  else if (stockStatus === 'negative-stock') where.currentStock = { lt: 0 };
  if (dataQuality) applyDataQualityFilter(where, dataQuality);
  if (priceStatus) applyPriceStatusFilter(where, priceStatus);
  if (dateAdded) applyDateAddedFilter(where, dateAdded);
  return where;
}

async function verifyCategoryAccess(categoryId: string, req: AuthRequest): Promise<void> {
  const category = await prisma.category.findUnique({ where: { id: categoryId } });
  if (!category) throw Object.assign(new Error('Category not found'), { status: 404 });
  if (req.departmentId && category.departmentId !== req.departmentId && category.departmentId !== null) {
    throw Object.assign(new Error('Access denied to this category'), { status: 403 });
  }
}

async function verifyLocationAccess(locationId: string | undefined | null, req: AuthRequest): Promise<void> {
  if (!locationId) return;
  const location = await prisma.location.findUnique({ where: { id: locationId } });
  if (!location) throw Object.assign(new Error('Location not found'), { status: 404 });
  if (req.departmentId && location.departmentId !== req.departmentId && location.departmentId !== null) {
    throw Object.assign(new Error('Access denied to this location'), { status: 403 });
  }
}

async function findExistingProduct(row: any) {
  if (row.id) return prisma.product.findUnique({ where: { id: row.id } });
  return null;
}

async function resolveImportSku(row: any, existing: any): Promise<string> {
  const requestedSku = row.sku?.trim();
  if (!existing && requestedSku) {
    const duplicateSku = await prisma.product.findUnique({ where: { sku: requestedSku }, select: { id: true } });
    if (duplicateSku) return generateSku();
  }
  if (requestedSku) return requestedSku;
  if (existing) return existing.sku;
  return generateSku();
}

async function handleImportStockMovement(product: any, existing: any, data: any, req: AuthRequest): Promise<boolean> {
  if (!existing) {
    await createOpeningStockForProduct(product, data.currentStock, data.locationId, req);
    return false;
  }

  const isTransfer = !!req.departmentId && existing.departmentId !== req.departmentId;
  if (isTransfer) {
    await createDepartmentTransferMovement(product, existing.departmentId, req.departmentId!, req.userId!);
  }
  return isTransfer;
}

async function processImportRow(row: any, req: AuthRequest, csvImportId: string, assignedId?: string): Promise<any> {
  const locationId = await resolveImportLocationId(row, req);
  const categoryId = await resolveImportCategoryId(row, req);
  const existing = await findExistingProduct(row);
  const sku = await resolveImportSku(row, existing);
  const data = {
    sku, name: row.name, description: row.description || null, categoryId, locationId,
    departmentId: req.departmentId, unit: row.unit || 'pcs',
    currentStock: Number.parseInt(row.currentStock) || 0,
    lowStockThreshold: Number.parseInt(row.lowStockThreshold) || 10,
    supplier: row.supplier || null, unitPrice: row.unitPrice ? Number.parseFloat(row.unitPrice) : null,
    status: row.status || 'active', expiryDate: row.expiryDate ? new Date(row.expiryDate) : null,
    leadTimeDays: row.leadTimeDays ? Number.parseInt(row.leadTimeDays) : null,
    notes: row.notes || null, source: 'csv_import', csvImportId, pendingApproval: true,
  } as any;
  const product = existing
    ? await prisma.product.update({ where: { id: existing.id }, data })
    : await prisma.product.create({ data: { ...(assignedId ? { id: assignedId } : {}), ...data } });
  const isTransfer = await handleImportStockMovement(product, existing, data, req);
  const existingAction = isTransfer ? 'MOVED_TO_DEPARTMENT' : 'UPDATE';
  const auditAction = existing ? existingAction : 'CREATE';
  const auditExtra = isTransfer ? { fromDepartmentId: existing!.departmentId, toDepartmentId: req.departmentId } : {};
  await logAudit({
    userId: req.userId, action: auditAction, entityType: 'product', entityId: product.id,
    changes: { name: row.name, sku: row.sku, currentStock: data.currentStock, source: 'csv_import', ...auditExtra },
  });
  return product;
}

// Get all products
router.get('/', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const page = Math.max(1, Number.parseInt(req.query.page as string) || 1);
    const limit = Math.min(Math.max(1, Number.parseInt(req.query.limit as string) || 50), 200);
    const skip = (page - 1) * limit;
    const orderByField = req.query.orderBy as string || 'createdAt';
    const orderDir: 'asc' | 'desc' = (req.query.orderDir as string) === 'asc' ? 'asc' : 'desc';

    const includeArchived = req.query.includeArchived === 'true';
    const baseFilter = buildProductBaseFilter(req, includeArchived);
    const whereFilter = applyProductQueryFilters(baseFilter, {
      search: (req.query.search as string)?.trim(),
      categoryId: req.query.categoryId as string,
      locationId: req.query.locationId as string,
      status: req.query.status as string,
      unit: req.query.unit as string,
      source: req.query.source as string,
      csvImportId: req.query.csvImportId as string,
      stockStatus: req.query.stockStatus as string,
      departmentId: req.query.departmentId as string,
      dataQuality: req.query.dataQuality as string,
      priceStatus: req.query.priceStatus as string,
      dateAdded: req.query.dateAdded as string,
    });

    // low-stock requires field-to-field comparison (Prisma doesn't support it natively)
    if (req.query.stockStatus === 'low-stock') {
      const rows = await prisma.$queryRaw<{ id: string }[]>`
        SELECT id FROM "Product" WHERE "currentStock" > 0 AND "currentStock" <= "lowStockThreshold"
      `;
      whereFilter.id = { in: rows.map(r => r.id) };
    }

    const orderByMap: Record<string, any> = {
      name: { name: orderDir }, sku: { sku: orderDir }, stock: { currentStock: orderDir },
      date: { createdAt: orderDir }, createdAt: { createdAt: orderDir }, 'low-stock': { currentStock: 'asc' },
    };
    const orderBy = orderByMap[orderByField] || { createdAt: 'desc' };

    const selectFields = {
      id: true, sku: true, name: true, description: true, categoryId: true, category: true,
      departmentId: true, department: true, unit: true, currentStock: true, lowStockThreshold: true,
      locationId: true, location: true, supplier: true, unitPrice: true, status: true,
      expiryDate: true, leadTimeDays: true, notes: true, source: true, csvImportId: true,
      createdAt: true, updatedAt: true,
    };

    const [total, products, activeCount, discontinuedCount, obsoleteCount, backorderCount, outOfStockCount, negativeStockCount] = await Promise.all([
      prisma.product.count({ where: whereFilter }),
      prisma.product.findMany({ where: whereFilter, select: selectFields, orderBy, skip, take: limit }),
      prisma.product.count({ where: { ...baseFilter, status: 'active' } }),
      prisma.product.count({ where: { ...baseFilter, status: 'discontinued' } }),
      prisma.product.count({ where: { ...baseFilter, status: 'obsolete' } }),
      prisma.product.count({ where: { ...baseFilter, status: 'on_backorder' } }),
      prisma.product.count({ where: { ...baseFilter, currentStock: 0 } }),
      prisma.product.count({ where: { ...baseFilter, currentStock: { lt: 0 } } }),
    ]);

    res.json({
      data: await attachLiveProductLocations(products),
      total,
      page,
      limit,
      stats: { active: activeCount, discontinued: discontinuedCount, obsolete: obsoleteCount, backorder: backorderCount, outOfStock: outOfStockCount, negativeStock: negativeStockCount },
    });
  } catch (error) {
    next(error);
  }
});

// Get product by ID
router.get('/:id', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const product = await prisma.product.findUnique({
      where: { id: req.params.id, pendingApproval: false },
      select: {
        id: true,
        sku: true,
        name: true,
        description: true,
        categoryId: true,
        category: true,
        departmentId: true,
        department: true,
        unit: true,
        currentStock: true,
        lowStockThreshold: true,
        locationId: true,
        location: true,
        supplier: true,
        unitPrice: true,
        status: true,
        expiryDate: true,
        leadTimeDays: true,
        notes: true,
        source: true,
        csvImportId: true,
        createdAt: true,
        updatedAt: true,
      },
    });
    if (!product) return res.status(404).json({ error: 'Product not found' });

    if (!canAccessDepartment(req, product.departmentId, true)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const [productWithLiveLocation] = await attachLiveProductLocations([product]);
    res.json(productWithLiveLocation);
  } catch (error) {
    next(error);
  }
});

// Get movement history for a product
router.get('/:id/movements', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const product = await prisma.product.findUnique({ where: { id: req.params.id } });
    if (!product) return res.status(404).json({ error: 'Product not found' });

    if (!canAccessDepartment(req, product.departmentId, true)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const movements = await prisma.stockMovementItem.findMany({
      where: { productId: req.params.id },
      include: {
        movement: { include: { user: { select: { name: true } } } },
        fromLocation: true,
        toLocation: true,
        stockDetail: { select: { stockId: true, assetTag: true } },
      },
      orderBy: { createdAt: 'desc' },
    });

    res.json(movements);
  } catch (error) {
    next(error);
  }
});

// Bulk create products — strict validation, department ownership checks, transactional opening stock & approval gating (Policy 5.1, 5.2, 5.4, 5.5)
router.post('/bulk', requireAdminForDirectWrite, validateBody(bulkProductsSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { products: rows } = req.body;
    const results: Array<{ index: number; success: boolean; name?: string; error?: string }> = [];
    const createdIds: string[] = [];

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      try {
        const name = row.name.trim();
        await verifyCategoryAccess(row.categoryId, req);
        await verifyLocationAccess(row.locationId, req);

        let sku = (row.sku || '').trim();
        if (!sku) {
          sku = await generateSku();
        } else {
          const existing = await prisma.product.findFirst({ where: { sku } });
          if (existing) {
            results.push({ index: i, success: false, name, error: `SKU "${sku}" already exists` });
            continue;
          }
        }

        const quantity = row.quantity !== undefined && row.quantity !== '' ? Number(row.quantity) : 0;
        const product = await prisma.$transaction(async (tx) => {
          const created = await tx.product.create({
            data: {
              sku,
              name,
              description: row.description || null,
              categoryId: row.categoryId,
              locationId: row.locationId || null,
              unit: row.unit || 'pcs',
              currentStock: quantity,
              lowStockThreshold: row.lowStockThreshold !== undefined && row.lowStockThreshold !== '' ? Number(row.lowStockThreshold) : 10,
              supplier: row.supplier || null,
              unitPrice: row.unitPrice !== undefined && row.unitPrice !== null && row.unitPrice !== '' ? Number(row.unitPrice) : null,
              status: 'active',
              notes: row.notes || null,
              departmentId: req.departmentId || null,
              pendingApproval: true,
            },
          });
          if (quantity > 0) {
            await createOpeningStockForProduct(created, quantity, row.locationId || null, req, tx);
          }
          return created;
        });

        createdIds.push(product.id);
        await logAudit({
          userId: req.userId,
          action: 'CREATE',
          entityType: 'product',
          entityId: product.id,
          changes: { sku, name, quantity, pendingApproval: true },
        });

        results.push({ index: i, success: true, name });
      } catch (err: unknown) {
        results.push({ index: i, success: false, error: err instanceof Error ? err.message : 'Unexpected error' });
      }
    }

    if (createdIds.length > 0) {
      const requestNo = await generateRequestNo();
      await prisma.importRequest.create({
        data: {
          requestNo,
          type: 'product_add',
          status: 'pending',
          productIds: createdIds,
          label: `Bulk product add (${createdIds.length} items)`,
          submittedBy: req.userId!,
          departmentId: req.departmentId || null,
          expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
        },
      });
    }

    const successCount = results.filter(r => r.success).length;
    const errorCount = results.filter(r => !r.success).length;
    res.json({ successCount, errorCount, results });
  } catch (error) {
    next(error);
  }
});

// Create product — atomic transactional product + opening stock + approval request (Policy 5.1, 5.2, 5.4)
router.post('/', requireAdminForDirectWrite, validateBody(createProductSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { sku, name, description, categoryId, locationId, unit, currentStock, lowStockThreshold, supplier, unitPrice, status, expiryDate, leadTimeDays, notes } = req.body;
    const generatedSku = sku || await generateSku();

    await verifyCategoryAccess(categoryId, req);
    await verifyLocationAccess(locationId, req);

    const stockValue = currentStock !== undefined && currentStock !== '' ? Number(currentStock) : 0;
    const requestNo = await generateRequestNo();

    // Policy 5.2: Wrap product creation, opening stock, and ImportRequest in one atomic transaction (no swallowed errors)
    const product = await prisma.$transaction(async (tx) => {
      const created = await tx.product.create({
        data: {
          sku: generatedSku, name, description, categoryId,
          locationId: locationId || null, departmentId: req.departmentId,
          unit: unit || 'pcs', currentStock: stockValue, lowStockThreshold: lowStockThreshold ?? 10,
          supplier: supplier || null,
          unitPrice: unitPrice !== null && unitPrice !== undefined && unitPrice !== '' ? Number(unitPrice) : null,
          status: status || 'active',
          expiryDate: expiryDate && expiryDate !== '' ? new Date(expiryDate) : null,
          leadTimeDays: leadTimeDays !== null && leadTimeDays !== undefined && leadTimeDays !== '' ? Number(leadTimeDays) : null,
          notes: notes || null, source: 'manual', pendingApproval: true,
        },
        include: { category: true, location: true, department: true },
      });

      if (stockValue > 0) {
        await createOpeningStockForProduct(created, stockValue, locationId || null, req, tx);
      }

      await tx.importRequest.create({
        data: {
          requestNo,
          type: 'product_add',
          status: 'pending',
          productIds: [created.id],
          label: `Added product: ${created.name} (${created.sku})`,
          submittedBy: req.userId!,
          departmentId: req.departmentId || null,
          expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
        },
      });

      return created;
    });

    await logAudit({ userId: req.userId, action: 'CREATE', entityType: 'product', entityId: product.id, changes: { name, sku: generatedSku, currentStock: stockValue } });

    res.status(201).json({
      ...product,
      _needsOpeningStock: false,
    });
  } catch (error: unknown) {
    if (error instanceof Error && (error as HttpError).status) return res.status((error as HttpError).status).json({ error: error.message });
    next(error);
  }
});

// Update product — strict schema rejects currentStock/departmentId mass-assignment (Policy 5.1 & 5.4)
router.put('/:id', requireAdminForDirectWrite, validateBody(updateProductSchema), async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const existing = await prisma.product.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Product not found' });
    if (!canAccessDepartment(req, existing.departmentId)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const validationError = validateProductWrite(req.body as ProductWriteBody, false);
    const { sku, name, description, categoryId, locationId, unit, lowStockThreshold, supplier, unitPrice, status, expiryDate, leadTimeDays, notes } = req.body;
    if (validationError) return res.status(400).json({ error: validationError });

    await verifyCategoryAccess(categoryId, req);
    await verifyLocationAccess(locationId, req);

    const product = await prisma.product.update({
      where: { id: req.params.id },
      data: {
        sku, name, description, categoryId,
        locationId: locationId || null, unit, lowStockThreshold,
        supplier: supplier || null,
        unitPrice: unitPrice !== null && unitPrice !== undefined && unitPrice !== '' ? parseFloat(unitPrice) : null,
        status: status || 'active',
        expiryDate: expiryDate && expiryDate !== '' ? new Date(expiryDate) : null,
        leadTimeDays: leadTimeDays !== null && leadTimeDays !== undefined && leadTimeDays !== '' ? Number.parseInt(leadTimeDays) : null,
        notes: notes || null,
      },
      include: { category: true, location: true, department: true },
    });

    await logAudit({ userId: req.userId, action: 'UPDATE', entityType: 'product', entityId: product.id, changes: { name, sku } });
    res.json(product);
  } catch (error: unknown) {
    if (error instanceof Error && (error as HttpError).status) return res.status((error as HttpError).status).json({ error: error.message });
    next(error);
  }
});

// Delete product (admin only)
router.delete('/:id', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'admin' && req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Staff must submit a delete request instead' });
    }

    const existing = await prisma.product.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Product not found' });
    if (!canAccessDepartment(req, existing.departmentId)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    if (existing.archivedAt) {
      return res.status(409).json({ error: 'Product is already archived' });
    }

    await prisma.product.update({
      where: { id: req.params.id },
      data: { archivedAt: new Date(), archivedBy: req.userId ?? null },
    });
    await logAudit({ userId: req.userId, action: 'ARCHIVE', entityType: 'product', entityId: req.params.id, changes: { name: existing.name } });
    res.json({ message: 'Product archived' });
  } catch (error) {
    next(error);
  }
});

// Unarchive a product
router.post('/:id/unarchive', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole !== 'admin' && req.userRole !== 'superadmin') {
      return res.status(403).json({ error: 'Only admins can unarchive products' });
    }

    const existing = await prisma.product.findUnique({ where: { id: req.params.id } });
    if (!existing) return res.status(404).json({ error: 'Product not found' });
    if (!canAccessDepartment(req, existing.departmentId)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    if (!existing.archivedAt) {
      return res.status(409).json({ error: 'Product is not archived' });
    }

    await prisma.product.update({
      where: { id: req.params.id },
      data: { archivedAt: null, archivedBy: null },
    });
    await logAudit({ userId: req.userId, action: 'UNARCHIVE', entityType: 'product', entityId: req.params.id, changes: { name: existing.name } });
    res.json({ message: 'Product restored' });
  } catch (error) {
    next(error);
  }
});

// Export products as CSV
router.get('/export/csv', async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const products = await prisma.product.findMany({
      select: {
        id: true,
        sku: true,
        name: true,
        description: true,
        categoryId: true,
        unit: true,
        currentStock: true,
        lowStockThreshold: true,
        locationId: true,
        supplier: true,
        unitPrice: true,
        status: true,
        expiryDate: true,
        leadTimeDays: true,
        notes: true,
      },
    });

    const csv = jsonToCsv(products);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="products.csv"');
    res.send(csv);
  } catch (error) {
    next(error);
  }
});

// Import products from CSV — staged with SHA-256 digest; bans client row.id cross-department overwrite (Policy 5.5)
// (Debug route POST /:id/create-opening-stock removed per Policy 5.2)
router.post('/import/csv', requireAdminForDirectWrite, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (typeof req.body.csv !== 'string' || !req.body.csv.trim()) {
      return res.status(400).json({ error: 'CSV data required' });
    }

    const rows = csvToJson<Record<string, string>>(req.body.csv);
    if (rows.length === 0) {
      return res.status(400).json({ error: 'CSV contains no data rows' });
    }
    if (rows.length > 5000) {
      return res.status(400).json({ error: 'CSV import exceeds maximum 5,000 rows' });
    }

    const fileName = req.body.fileName || null;
    const stagedRows: Array<Record<string, unknown>> = [];
    const errors: Array<{ row: number; error: string }> = [];
    const now = new Date();
    const { csvImportId } = await allocateCsvRange(rows.length);

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      try {
        // Policy 5.5: Prohibit client-supplied primary key IDs to prevent cross-department overwrites
        if (row.id && row.id.trim() !== '') {
          throw new Error('Client-supplied product id is prohibited in CSV imports');
        }
        const name = (row.name || '').trim();
        if (!name || name.length > 200) {
          throw new Error('name must be a non-empty string under 200 characters');
        }
        const categoryId = await resolveImportCategoryId(row, req);
        const locationId = await resolveImportLocationId(row, req);

        const stock = row.currentStock !== undefined && row.currentStock !== '' ? Number(row.currentStock) : 0;
        if (!Number.isInteger(stock) || stock < 0 || stock > MAX_STOCK_QTY) {
          throw new Error(`currentStock must be an integer between 0 and ${MAX_STOCK_QTY}`);
        }
        const threshold = row.lowStockThreshold !== undefined && row.lowStockThreshold !== '' ? Number(row.lowStockThreshold) : 10;
        if (!Number.isInteger(threshold) || threshold < 0 || threshold > MAX_STOCK_QTY) {
          throw new Error(`lowStockThreshold must be an integer between 0 and ${MAX_STOCK_QTY}`);
        }
        const price = row.unitPrice !== undefined && row.unitPrice !== '' ? Number(row.unitPrice) : null;
        if (price !== null && (!Number.isFinite(price) || price < 0 || price > MAX_UNIT_PRICE)) {
          throw new Error(`unitPrice must be between 0 and ${MAX_UNIT_PRICE}`);
        }
        const status = (row.status || 'active').trim();
        if (!VALID_PRODUCT_STATUSES.includes(status as any)) {
          throw new Error(`Invalid status "${status}"`);
        }
        const leadTime = row.leadTimeDays !== undefined && row.leadTimeDays !== '' ? Number(row.leadTimeDays) : null;
        if (leadTime !== null && (!Number.isInteger(leadTime) || leadTime < 0 || leadTime > 3650)) {
          throw new Error('leadTimeDays must be an integer between 0 and 3650');
        }

        stagedRows.push({
          sku: row.sku?.trim() || '',
          name,
          description: row.description || null,
          categoryId,
          locationId,
          departmentId: req.departmentId || null,
          unit: row.unit || 'pcs',
          currentStock: stock,
          lowStockThreshold: threshold,
          supplier: row.supplier || null,
          unitPrice: price,
          status,
          expiryDate: row.expiryDate ? new Date(row.expiryDate).toISOString() : null,
          leadTimeDays: leadTime,
          notes: row.notes || null,
          csvImportId,
        });
      } catch (err: any) {
        errors.push({ row: i + 1, error: err.message });
      }
    }

    if (stagedRows.length === 0) {
      return res.status(400).json({
        staged: 0,
        csvImportId,
        errors,
        error: 'No valid CSV rows to stage for approval',
      });
    }

    const stagedPayload = JSON.stringify(stagedRows);
    const payloadSha256 = crypto.createHash('sha256').update(stagedPayload, 'utf8').digest('hex');
    const batchRequestNo = await generateRequestNo();
    const importRequest = await prisma.importRequest.create({
      data: {
        requestNo: batchRequestNo,
        type: 'csv_import',
        status: 'pending',
        productIds: [],
        csvImportId,
        stagedPayload,
        payloadSha256,
        label: `Item Imported CSV — ${fileName || 'import'} — ${now.toISOString().slice(0, 10)}`,
        submittedBy: req.userId!,
        departmentId: req.departmentId || null,
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      },
    });

    await logAudit({
      userId: req.userId,
      action: 'CSV_IMPORT_STAGE',
      entityType: 'import_request',
      entityId: importRequest.id,
      changes: { csvImportId, stagedCount: stagedRows.length, errorCount: errors.length, payloadSha256 },
    });

    res.status(202).json({
      staged: stagedRows.length,
      created: 0,
      importRequestId: importRequest.id,
      csvImportId,
      payloadSha256,
      errors,
      message: `Staged ${stagedRows.length} product(s) pending superadmin approval${errors.length > 0 ? ` with ${errors.length} errors` : ''}`,
    });
  } catch (error) {
    next(error);
  }
});

export default router;
