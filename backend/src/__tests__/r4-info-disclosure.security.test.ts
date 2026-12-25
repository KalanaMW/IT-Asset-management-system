/**
 * Member 04 — R4 Information Disclosure Security Verification Suite (Policy Sections 7.1–7.7)
 * Owner: Weerasundara H.N. (225112G)
 */
import request from 'supertest';
import app from '../app';
import prisma from '../utils/prisma';
import { SAFE_PRODUCT_DETAIL, SAFE_PRODUCT_SUMMARY, SAFE_USER_SELECT } from '../utils/projections';
import { superadmin, adminUser, DEPT, sign } from './testHelpers';

jest.mock('../utils/prisma', () => {
  const mock: any = {
    user: {
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    product: {
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
      aggregate: jest.fn().mockResolvedValue({ _sum: { currentStock: 0 } }),
      groupBy: jest.fn().mockResolvedValue([]),
    },
    category: {
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    location: {
      findFirst: jest.fn().mockResolvedValue(null),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    floorPlan: { count: jest.fn().mockResolvedValue(0) },
    stockDetail: {
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
      groupBy: jest.fn().mockResolvedValue([]),
    },
    deployedStock: { findFirst: jest.fn() },
    stockMovement: {
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    stockMovementItem: { findMany: jest.fn().mockResolvedValue([]) },
    exportRequest: {
      create: jest.fn(),
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    importRequest: { count: jest.fn().mockResolvedValue(0), findMany: jest.fn().mockResolvedValue([]) },
    deleteRequest: { count: jest.fn().mockResolvedValue(0), findMany: jest.fn().mockResolvedValue([]) },
    passwordChangeRequest: { count: jest.fn().mockResolvedValue(0), findMany: jest.fn().mockResolvedValue([]) },
    editRequest: { count: jest.fn().mockResolvedValue(0), findMany: jest.fn().mockResolvedValue([]) },
    auditLog: {
      findFirst: jest.fn().mockResolvedValue(null),
      create: jest.fn().mockResolvedValue({}),
    },
  };
  mock.$transaction = jest.fn(async (cb: any) => (typeof cb === 'function' ? cb(mock) : cb));
  return { __esModule: true, default: mock };
});

const mp = prisma as any;

const multiDeptAdmin = {
  id: 'user-admin-multi',
  role: 'admin',
  initialSetupComplete: true,
  adminDepartments: [{ departmentId: 'dept-1' }, { departmentId: 'dept-2' }],
  staffDepartments: [],
};

describe('R4 Information Disclosure Controls (Member 04 — Policy 7.1–7.7)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mp.auditLog.findFirst.mockResolvedValue(null);
    mp.auditLog.create.mockResolvedValue({});
  });

  // Policy 7.1: Block ?departmentId= query-string pivot into unauthorized department
  test('Policy 7.1: GET /api/products?departmentId=dept-secret returns 403 for unauthorized admin', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser); // assigned only to dept-1

    const res = await request(app)
      .get('/api/products?departmentId=dept-secret')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', 'all-departments');

    expect(res.status).toBe(403);
    expect(mp.product.findMany).not.toHaveBeenCalled();
  });

  // Policy 7.1: Block cross-department GPS/deployment lookup via GET /api/stock-details/:id/deployment
  test('Policy 7.1: GET /api/stock-details/:id/deployment blocks foreign department items (403)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.stockDetail.findUnique.mockResolvedValue({
      id: 'sd-foreign',
      product: { departmentId: 'dept-foreign' },
    });

    const res = await request(app)
      .get('/api/stock-details/sd-foreign/deployment')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT);

    expect(res.status).toBe(403);
    expect(mp.deployedStock.findFirst).not.toHaveBeenCalled();
  });

  // Policy 7.2: Safe user projection prevents User.passwordHash serialization
  test('Policy 7.2: GET /api/stock-movements/:id and /stock-details/:id/movements use SAFE_USER_SELECT (no user: true)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.stockMovement.findUnique.mockResolvedValue({
      id: 'mvt-1',
      departmentId: DEPT,
      items: [],
      user: { id: 'u1', name: 'Admin', email: 'a@ims.local', role: 'admin', departmentId: DEPT },
    });

    const movRes = await request(app)
      .get('/api/stock-movements/mvt-1')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT);

    expect(movRes.status).toBe(200);
    expect(mp.stockMovement.findUnique).toHaveBeenCalledWith(
      expect.objectContaining({
        include: expect.objectContaining({
          user: { select: SAFE_USER_SELECT },
        }),
      }),
    );
    expect(movRes.body.user.passwordHash).toBeUndefined();

    mp.stockDetail.findUnique.mockResolvedValue({
      id: 'sd-1',
      product: { departmentId: DEPT },
    });
    const histRes = await request(app)
      .get('/api/stock-details/sd-1/movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT);
    expect(histRes.status).toBe(200);
    expect(mp.stockDetail.findUnique).toHaveBeenCalledWith({
      where: { id: 'sd-1' },
      select: { id: true, product: { select: { departmentId: true } } },
    });
    expect(mp.stockMovementItem.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        include: expect.objectContaining({
          movement: { include: { user: { select: SAFE_USER_SELECT } } },
        }),
      }),
    );
  });

  test('Policy 7.7: stock-detail responses use an allowlisted product projection', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    const listRes = await request(app)
      .get('/api/stock-details')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT);

    expect(listRes.status).toBe(200);
    expect(mp.stockDetail.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        include: expect.objectContaining({
          product: { select: SAFE_PRODUCT_DETAIL },
        }),
      }),
    );

    mp.stockDetail.findUnique.mockResolvedValue({
      id: 'sd-safe',
      product: {
        id: 'product-safe',
        sku: 'SKU-1',
        name: 'Laptop',
        description: 'Department laptop',
        categoryId: 'category-1',
        departmentId: DEPT,
        unit: 'pcs',
        supplier: 'Approved supplier',
        unitPrice: 1200,
        status: 'active',
        category: { id: 'category-1', name: 'Computers' },
        department: { id: DEPT, name: 'IT' },
      },
      currentLocation: null,
      movementItems: [],
    });

    const res = await request(app)
      .get('/api/stock-details/sd-safe')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT);

    expect(res.status).toBe(200);
    expect(mp.stockDetail.findUnique).toHaveBeenCalledWith(
      expect.objectContaining({
        include: expect.objectContaining({
          product: { select: SAFE_PRODUCT_DETAIL },
        }),
      }),
    );
    expect(res.body.product).toMatchObject({
      sku: 'SKU-1',
      supplier: 'Approved supplier',
      unitPrice: 1200,
      category: { name: 'Computers' },
      department: { name: 'IT' },
    });
  });

  // Policy 7.3: Block direct /export/csv for non-superadmin across all 4 routes
  test('Policy 7.3: direct /export/csv routes return 403 for department admins', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    const token = sign(adminUser.id, 'admin');

    for (const path of [
      '/api/products/export/csv',
      '/api/stock-movements/export/csv',
      '/api/categories/export/csv',
      '/api/locations/export/csv',
    ]) {
      const res = await request(app)
        .get(path)
        .set('Authorization', `Bearer ${token}`)
        .set('X-Department-Id', DEPT);
      expect(res.status).toBe(403);
    }
  });

  // Policy 7.3: Export requests generate CSV server-side, strip csvData on 201, enforce active dept & 7-day TTL & no-store
  test('Policy 7.3: export-requests ignores client csvData, strips csvData in 201, blocks revoked/expired downloads', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.product.findMany.mockResolvedValue([
      { id: 'p1', sku: 'SKU-1', name: 'Safe Item', departmentId: DEPT },
    ]);
    mp.exportRequest.create.mockImplementation(async ({ data }: any) => ({
      id: 'exp-1',
      ...data,
    }));

    const createRes = await request(app)
      .post('/api/export-requests')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({
        type: 'products',
        label: 'Dept 1 Export',
        csvData: 'spoofed,secret\n1,2', // Must be ignored!
      });

    expect(createRes.status).toBe(201);
    expect(createRes.body.csvData).toBeUndefined();
    const storedCsv = mp.exportRequest.create.mock.calls[0][0].data.csvData;
    expect(storedCsv).not.toContain('spoofed');
    expect(storedCsv).toContain('Safe Item');

    // Download blocked (403) if admin lost assignment to exportRequest.departmentId
    mp.exportRequest.findUnique.mockResolvedValueOnce({
      id: 'exp-revoked',
      type: 'products',
      csvData: 'sku,name\n1,A',
      requestedBy: adminUser.id,
      departmentId: 'dept-revoked',
      status: 'approved',
      reviewedAt: new Date(),
    });
    const revokedRes = await request(app)
      .get('/api/export-requests/exp-revoked/download')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(revokedRes.status).toBe(403);

    // Download blocked (410 Gone) if approved > 7 days ago
    mp.exportRequest.findUnique.mockResolvedValueOnce({
      id: 'exp-expired',
      type: 'products',
      csvData: 'sku,name\n1,A',
      requestedBy: adminUser.id,
      departmentId: DEPT,
      status: 'approved',
      reviewedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
    });
    const expiredRes = await request(app)
      .get('/api/export-requests/exp-expired/download')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(expiredRes.status).toBe(410);

    // Valid download sets Cache-Control: no-store
    mp.exportRequest.findUnique.mockResolvedValueOnce({
      id: 'exp-valid',
      type: 'products',
      csvData: 'sku,name\n1,A',
      requestedBy: adminUser.id,
      departmentId: DEPT,
      status: 'approved',
      reviewedAt: new Date(),
    });
    const okRes = await request(app)
      .get('/api/export-requests/exp-valid/download')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(okRes.status).toBe(200);
    expect(okRes.headers['cache-control']).toMatch(/no-store/i);

    // Multi-department admin must select a single specific department before creating export request
    mp.user.findUnique.mockResolvedValue(multiDeptAdmin);
    const multiDeptCreate = await request(app)
      .post('/api/export-requests')
      .set('Authorization', `Bearer ${sign(multiDeptAdmin.id, 'admin')}`)
      .set('X-Department-Id', 'all-departments')
      .send({ type: 'products', label: 'Cross-Dept Export' });
    expect(multiDeptCreate.status).toBe(400);
    expect(multiDeptCreate.body.error).toMatch(/specific department/i);
  });

  // Policy 7.4: Block ?role=superadmin override, filter unrelated departments, uniform 403 anti-enumeration
  test('Policy 7.4: GET /api/users blocks ?role=superadmin for admin, strips foreign depts, returns uniform 403 on GET /:id', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    const roleEnumRes = await request(app)
      .get('/api/users?role=superadmin')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(roleEnumRes.status).toBe(403);

    // Shared staff member also assigned to dept-secret -> dept-secret stripped from response
    mp.user.count.mockResolvedValueOnce(1);
    mp.user.findMany.mockResolvedValueOnce([
      {
        id: 'staff-shared',
        name: 'Shared Staff',
        email: 'shared@ims.local',
        role: 'staff',
        departmentId: DEPT,
        adminDepartments: [],
        staffDepartments: [
          { departmentId: DEPT, department: { id: DEPT, name: 'IT' } },
          { departmentId: 'dept-secret', department: { id: 'dept-secret', name: 'Finance' } },
        ],
      },
    ]);
    const listRes = await request(app)
      .get('/api/users')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.data[0].staffDepartments).toHaveLength(1);
    expect(listRes.body.data[0].staffDepartments[0].departmentId).toBe(DEPT);

    // Uniform 403 for both missing ID and foreign user ID
    mp.user.findUnique.mockImplementation(async ({ where }: any) => {
      if (where.id === adminUser.id) return adminUser;
      if (where.id === 'sa-other') {
        return { id: 'sa-other', role: 'superadmin', staffDepartments: [], adminDepartments: [] };
      }
      return null;
    });
    const missingIdRes = await request(app)
      .get('/api/users/does-not-exist')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(missingIdRes.status).toBe(403);
    expect(missingIdRes.body.error).toBe('Access denied');

    const foreignIdRes = await request(app)
      .get('/api/users/sa-other')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(foreignIdRes.status).toBe(403);
    expect(foreignIdRes.body.error).toBe('Access denied');
  });

  // Policy 7.5: Dashboard stats, recent-requests, and recent-movements strictly scoped even under all-departments
  test('Policy 7.5: dashboard scopes pending requests under all-departments and uses SAFE_PRODUCT_SUMMARY', async () => {
    mp.user.findUnique.mockResolvedValue(multiDeptAdmin);

    const reqRes = await request(app)
      .get('/api/dashboard/recent-requests')
      .set('Authorization', `Bearer ${sign(multiDeptAdmin.id, 'admin')}`)
      .set('X-Department-Id', 'all-departments');

    expect(reqRes.status).toBe(200);
    expect(mp.deleteRequest.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          status: 'pending',
          requester: { staffDepartments: { some: { departmentId: { in: ['dept-1', 'dept-2'] } } } },
        }),
      }),
    );
    expect(mp.importRequest.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          status: 'pending',
          departmentId: { in: ['dept-1', 'dept-2'] },
        }),
      }),
    );

    const movRes = await request(app)
      .get('/api/dashboard/recent-movements')
      .set('Authorization', `Bearer ${sign(multiDeptAdmin.id, 'admin')}`)
      .set('X-Department-Id', 'all-departments');
    expect(movRes.status).toBe(200);
    expect(mp.stockMovement.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        include: expect.objectContaining({
          items: { include: { product: { select: SAFE_PRODUCT_SUMMARY } } },
        }),
      }),
    );
  });
});
