import { Router, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import { SAFE_PRODUCT_SUMMARY } from '../utils/projections';

const router = Router();

/**
 * Policy 7.5: Build strict tenant-scoped filter for dashboard queries.
 * Works identically for single-department selection AND 'all-departments' view
 * so non-superadmin users never fall back to global unscoped queries.
 */
function getAllowedDepartmentIds(req: AuthRequest): string[] | null {
  if (req.userRole === 'superadmin') return null; // Unscoped superadmin view
  if (req.departmentId && req.departmentId !== 'all-departments') {
    return [req.departmentId];
  }
  if (req.departmentIds && req.departmentIds.length > 0) {
    return req.departmentIds;
  }
  return req.accessibleDepartmentIds && req.accessibleDepartmentIds.length > 0
    ? req.accessibleDepartmentIds
    : ['__no_department_access__'];
}

function buildStrictDeptFilter(allowedDeptIds: string[] | null): Record<string, any> {
  if (allowedDeptIds === null) return {};
  return allowedDeptIds.length === 1
    ? { departmentId: allowedDeptIds[0] }
    : { departmentId: { in: allowedDeptIds } };
}

router.get('/stats', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const allowedDeptIds = getAllowedDepartmentIds(req);
    const departmentFilter = buildStrictDeptFilter(allowedDeptIds);
    const productFilter = { ...departmentFilter, pendingApproval: false };
    const stockDetailFilter = { product: { ...departmentFilter, pendingApproval: false } };

    const now = new Date();
    const thirtyDaysFromNow = new Date(now);
    thirtyDaysFromNow.setDate(thirtyDaysFromNow.getDate() + 30);
    const threeMonthsAgo = new Date(now);
    threeMonthsAgo.setMonth(threeMonthsAgo.getMonth() - 3);

    // Policy 7.5: Scope unassignedLocation lookup to authorized department(s)
    const unassignedLocation = await prisma.location.findFirst({
      where: { ...departmentFilter, name: { contains: 'unassigned', mode: 'insensitive' } },
      select: { id: true },
    });

    const [
      totalProducts, totalStock, totalLocations, totalFloorPlans,
      allProducts, totalInventoryItems,
      itemStatusGroups, warrantyExpiringSoon,
      categoryGroups, locationGroups,
      missingDetailsCount,
      unconfirmedMovementsCount,
      unverifiedItemsCount,
      totalCategories,
    ] = await Promise.all([
      prisma.product.count({ where: productFilter }),
      prisma.product.aggregate({ _sum: { currentStock: true }, where: productFilter }),
      prisma.location.count({ where: departmentFilter }),
      prisma.floorPlan.count({ where: departmentFilter }),
      prisma.product.findMany({
        where: productFilter,
        select: { currentStock: true, lowStockThreshold: true, unitPrice: true, locationId: true },
      }),
      prisma.stockDetail.count({ where: stockDetailFilter }),
      prisma.stockDetail.groupBy({
        by: ['currentStatus'],
        where: stockDetailFilter,
        _count: { id: true },
      }),
      prisma.stockDetail.count({
        where: {
          ...stockDetailFilter,
          warrantyExpiry: { gte: now, lte: thirtyDaysFromNow },
          currentStatus: { notIn: ['sold', 'disposed', 'lost'] },
        },
      }),
      prisma.product.groupBy({
        by: ['categoryId'],
        where: productFilter,
        _count: { id: true },
        _sum: { currentStock: true },
        orderBy: { _count: { id: 'desc' } },
        take: 6,
      }),
      prisma.stockDetail.groupBy({
        by: ['currentLocationId'],
        where: { ...stockDetailFilter, currentLocationId: { not: null } },
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
        take: 6,
      }),
      prisma.stockDetail.count({
        where: {
          ...stockDetailFilter,
          currentStatus: { notIn: ['sold', 'disposed', 'lost'] },
          OR: [
            { assetTag: null },
            { assetTag: '' },
            { barcode: null },
            { barcode: '' },
            { serialNumber: null },
            { serialNumber: '' },
            { modelNumber: null },
            { modelNumber: '' },
            { warrantyExpiry: null },
            { currentLocationId: null },
            { macId: null },
            { macId: '' },
          ],
        },
      }),
      prisma.stockMovement.count({
        where: { ...departmentFilter, status: 'pending' },
      }),
      prisma.stockDetail.count({
        where: {
          ...stockDetailFilter,
          currentStatus: { notIn: ['sold', 'disposed', 'lost'] },
          OR: [
            { lastCheckedDate: null },
            { lastCheckedDate: { lt: threeMonthsAgo } },
          ],
        },
      }),
      prisma.category.count({ where: departmentFilter }),
    ]);

    const unassignedLocationCount = unassignedLocation
      ? allProducts.filter(p => p.locationId === unassignedLocation.id || !p.locationId).length
      : allProducts.filter(p => !p.locationId).length;
    const lowStockCount     = allProducts.filter(p => p.currentStock > 0 && p.currentStock <= p.lowStockThreshold).length;
    const outOfStockCount   = allProducts.filter(p => p.currentStock === 0).length;
    const negativeStockCount = allProducts.filter(p => p.currentStock < 0).length;
    const goodStockCount    = allProducts.filter(p => p.currentStock > p.lowStockThreshold).length;

    const totalInventoryValue = allProducts.reduce((sum, p) => {
      return sum + (p.currentStock > 0 && p.unitPrice ? p.currentStock * p.unitPrice : 0);
    }, 0);

    const statusMap: Record<string, number> = {};
    for (const g of itemStatusGroups) statusMap[g.currentStatus] = g._count.id;
    const itemsAvailable = statusMap['active'] || 0;
    const itemsInUse     = (statusMap['deployed'] || 0) + (statusMap['borrowed'] || 0);
    const itemsForRepair = (statusMap['under-repair'] || 0) + (statusMap['repair'] || 0) + (statusMap['damaged'] || 0);
    const itemsLost      = statusMap['lost'] || 0;

    // Policy 7.5: Scope ALL pending request counts strictly to allowedDeptIds (including under all-departments)
    let pendingRequestsCount = 0;
    if (req.userRole !== 'staff') {
      const staffRequesterFilter = allowedDeptIds === null
        ? {}
        : { requester: { staffDepartments: { some: { departmentId: { in: allowedDeptIds } } } } };

      const [r1, r2, r3, r4] = await Promise.all([
        prisma.importRequest.count({ where: { status: 'pending', ...departmentFilter } }),
        prisma.deleteRequest.count({ where: { status: 'pending', ...staffRequesterFilter } }),
        prisma.passwordChangeRequest.count({ where: { status: 'pending', ...staffRequesterFilter } }),
        prisma.editRequest.count({ where: { status: 'pending', ...(allowedDeptIds === null ? {} : { product: departmentFilter }) } }),
      ]);
      pendingRequestsCount = r1 + r2 + r3 + r4;
    }

    const categoryIds = categoryGroups.map(c => c.categoryId);
    const categoryNames = categoryIds.length > 0
      ? await prisma.category.findMany({ where: { id: { in: categoryIds } }, select: { id: true, name: true } })
      : [];
    const categoryMap = Object.fromEntries(categoryNames.map(c => [c.id, c.name]));
    const categoryBreakdown = categoryGroups.map(g => ({
      name: categoryMap[g.categoryId] || 'Unknown',
      count: g._count.id,
      stock: g._sum.currentStock || 0,
    }));

    const locationIds = locationGroups
      .map(l => l.currentLocationId)
      .filter((id): id is string => id !== null);
    const locationNames = locationIds.length > 0
      ? await prisma.location.findMany({ where: { id: { in: locationIds } }, select: { id: true, name: true } })
      : [];
    const locationMap = Object.fromEntries(locationNames.map(l => [l.id, l.name]));
    const locationBreakdown = locationGroups
      .filter(g => g.currentLocationId !== null)
      .map(g => ({
        name: locationMap[g.currentLocationId!] || 'Unknown',
        count: g._count.id,
      }));

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      totalProducts,
      totalStock: totalStock._sum.currentStock || 0,
      totalInventoryItems,
      lowStockCount, outOfStockCount, negativeStockCount, goodStockCount,
      totalLocations, totalFloorPlans,
      unassignedLocationCount,
      unassignedLocationId: unassignedLocation?.id ?? null,
      missingDetailsCount,
      totalInventoryValue,
      itemsAvailable, itemsInUse, itemsForRepair, itemsLost,
      warrantyExpiringSoon,
      categoryBreakdown,
      locationBreakdown,
      unconfirmedMovementsCount,
      unverifiedItemsCount,
      pendingRequestsCount,
      totalCategories,
    });
  } catch (error) {
    next(error);
  }
});

router.get('/recent-movements', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const allowedDeptIds = getAllowedDepartmentIds(req);
    const departmentFilter = buildStrictDeptFilter(allowedDeptIds);

    // Policy 7.2: Use SAFE_PRODUCT_SUMMARY instead of unfiltered product: true
    const movements = await prisma.stockMovement.findMany({
      include: {
        items: { include: { product: { select: SAFE_PRODUCT_SUMMARY } } },
        user: { select: { name: true } },
      },
      where: {
        ...departmentFilter,
        items: { none: { product: { pendingApproval: true } } },
      },
      orderBy: { createdAt: 'desc' },
      take: 10,
    });

    const formatted = movements.map((m) => ({
      ...m,
      products: m.items.map(item => item.product.name).join(', '),
    }));

    res.setHeader('Cache-Control', 'no-store');
    res.json(formatted);
  } catch (error) {
    next(error);
  }
});

router.get('/recent-requests', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    if (req.userRole === 'staff') return res.json([]);

    const allowedDeptIds = getAllowedDepartmentIds(req);
    const departmentFilter = buildStrictDeptFilter(allowedDeptIds);
    const staffRequesterFilter = allowedDeptIds === null
      ? {}
      : { requester: { staffDepartments: { some: { departmentId: { in: allowedDeptIds } } } } };

    // Policy 7.5: Strictly scope all 4 request feeds to authorized departments
    const [imports, deletes, passwords, edits] = await Promise.all([
      prisma.importRequest.findMany({
        where: { status: 'pending', ...departmentFilter },
        include: { submitter: { select: { name: true } } },
        orderBy: { createdAt: 'desc' },
        take: 5,
      }),
      prisma.deleteRequest.findMany({
        where: { status: 'pending', ...staffRequesterFilter },
        include: { requester: { select: { name: true } } },
        orderBy: { createdAt: 'desc' },
        take: 5,
      }),
      prisma.passwordChangeRequest.findMany({
        where: { status: 'pending', ...staffRequesterFilter },
        include: { requester: { select: { name: true } } },
        orderBy: { createdAt: 'desc' },
        take: 5,
      }),
      prisma.editRequest.findMany({
        where: { status: 'pending', ...(allowedDeptIds === null ? {} : { product: departmentFilter }) },
        include: { requester: { select: { name: true } }, product: { select: { name: true } } },
        orderBy: { createdAt: 'desc' },
        take: 5,
      }),
    ]);

    const combined = [
      ...imports.map(r => ({ id: r.id, type: 'import',   label: r.label || r.requestNo || 'CSV Import', requesterName: r.submitter.name, createdAt: r.createdAt.toISOString() })),
      ...deletes.map(r => ({ id: r.id, type: 'delete',   label: r.entityName,                           requesterName: r.requester.name, createdAt: r.createdAt.toISOString() })),
      ...passwords.map(r => ({ id: r.id, type: 'password', label: 'Password Reset',                     requesterName: r.requester.name, createdAt: r.createdAt.toISOString() })),
      ...edits.map(r => ({ id: r.id, type: 'edit',       label: r.product.name,                         requesterName: r.requester.name, createdAt: r.createdAt.toISOString() })),
    ];

    combined.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    res.setHeader('Cache-Control', 'no-store');
    res.json(combined.slice(0, 8));
  } catch (error) {
    next(error);
  }
});

export default router;
