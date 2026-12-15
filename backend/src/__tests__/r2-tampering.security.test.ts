/**
 * Member 02 — R2 Tampering Security Verification Suite (Policy Sections 5.1–5.6)
 * Owner: Madhumalka W.K. (225067V)
 */
import crypto from 'crypto';
import request from 'supertest';
import app from '../app';
import prisma from '../utils/prisma';
import { jsonToCsv, sanitizeCsvCell } from '../utils/csv';
import { expireOverdueRequests } from '../routes/importRequests';
import { superadmin, adminUser, DEPT, sign } from './testHelpers';

jest.mock('../utils/idGenerator', () => ({
  generateMovementNo: jest.fn().mockResolvedValue('MVT-2026-000099'),
  generateStockId: jest.fn().mockResolvedValue('STK-000099'),
  generateSku: jest.fn().mockResolvedValue('SKU-000099'),
  generateRequestNo: jest.fn().mockResolvedValue('REQ-2026-000099'),
  generateImportBatchId: jest.fn().mockResolvedValue('IMP-20261215-0001'),
}));

jest.mock('../utils/prisma', () => {
  const mock: any = {
    user: { findUnique: jest.fn() },
    category: { findUnique: jest.fn(), findFirst: jest.fn() },
    location: { findUnique: jest.fn(), findFirst: jest.fn() },
    product: {
      findUnique: jest.fn(),
      findFirst: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
      deleteMany: jest.fn(),
    },
    stockDetail: {
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      create: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
      deleteMany: jest.fn(),
    },
    stockMovement: {
      findUnique: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
      deleteMany: jest.fn(),
    },
    stockMovementItem: {
      create: jest.fn(),
      deleteMany: jest.fn(),
    },
    importCounter: {
      upsert: jest.fn().mockResolvedValue({ name: 'product_csv_import', nextNumber: 1 }),
      update: jest.fn().mockResolvedValue({}),
    },
    importRequest: {
      findMany: jest.fn().mockResolvedValue([]),
      findUnique: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
    auditLog: { create: jest.fn().mockResolvedValue({}) },
  };
  mock.$transaction = jest.fn(async (cb: any) => (typeof cb === 'function' ? cb(mock) : cb));
  return { __esModule: true, default: mock };
});

const mp = prisma as any;

const staffUser = {
  id: 'user-staff-1',
  role: 'staff',
  initialSetupComplete: true,
  adminDepartments: [],
  staffDepartments: [{ departmentId: DEPT }],
};

describe('R2 Tampering Controls (Member 02 — Policy 5.1–5.6)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mp.auditLog.create.mockResolvedValue({});
    mp.stockMovement.updateMany.mockResolvedValue({ count: 1 });
    mp.importRequest.updateMany.mockResolvedValue({ count: 1 });
  });

  // Policy 5.1: Reject negative quantity on stock_out with stockDetailId (sign-flip attack)
  test('Policy 5.1: POST /api/stock-movements rejects negative quantity on stock_out even with stockDetailId', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    const res = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({
        movementType: 'stock_out',
        items: [{ productId: 'prod-1', stockDetailId: 'sd-1', quantity: -5 }],
      });

    expect(res.status).toBe(400);
    expect(mp.stockMovement.create).not.toHaveBeenCalled();
  });

  // Policy 5.1: Reject mass-assignment of currentStock or departmentId on PUT /api/products/:id
  test('Policy 5.1: PUT /api/products/:id rejects mass-assignment fields (currentStock, departmentId, pendingApproval)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    const res = await request(app)
      .put('/api/products/prod-1')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ name: 'Laptop', categoryId: 'cat-1', currentStock: 9999 });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/Unknown or disallowed field "currentStock"/i);
  });

  // Policy 5.2: Removed debug opening-stock endpoint returns 404
  test('Policy 5.2: Debug backdoor POST /api/products/:id/create-opening-stock is removed (404)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    const res = await request(app)
      .post('/api/products/prod-1/create-opening-stock')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ quantity: 50 });

    expect(res.status).toBe(404);
  });

  // Policy 5.3: Block PUT pending -> cancelled AND enforce atomic single-reversal lock
  test('Policy 5.3: PUT /:id blocks status=cancelled (400) and POST /:id/reverse rejects double reversal (409)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    const cancelViaPut = await request(app)
      .put('/api/stock-movements/mvt-1')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ status: 'cancelled' });
    expect(cancelViaPut.status).toBe(400);

    // Already reversed movement returns 409
    mp.stockMovement.findUnique.mockResolvedValueOnce({
      id: 'mvt-committed',
      movementNo: 'MVT-2026-000001',
      movementType: 'stock_out',
      status: 'committed',
      departmentId: DEPT,
      reversedByMovementId: 'rev-existing',
      items: [],
    });
    const repeatRev = await request(app)
      .post('/api/stock-movements/mvt-committed/reverse')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ reason: 'duplicate attempt' });
    expect(repeatRev.status).toBe(409);

    // Concurrent race losing updateMany lock (count === 0) returns 409
    mp.stockMovement.findUnique.mockResolvedValueOnce({
      id: 'mvt-race',
      movementNo: 'MVT-2026-000002',
      movementType: 'stock_out',
      status: 'committed',
      departmentId: DEPT,
      reversedByMovementId: null,
      items: [],
    });
    mp.stockMovement.create.mockResolvedValueOnce({ id: 'rev-race', movementNo: 'MVT-2026-000099' });
    mp.stockMovement.updateMany.mockResolvedValueOnce({ count: 0 });
    const raceRev = await request(app)
      .post('/api/stock-movements/mvt-race/reverse')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ reason: 'concurrent attempt' });
    expect(raceRev.status).toBe(409);
  });

  // Policy 5.4: Block staff direct writes and cross-department product tampering
  test('Policy 5.4: staff cannot directly create stock movements or products (403); foreign-dept productId blocked (403)', async () => {
    mp.user.findUnique.mockResolvedValue(staffUser);

    const staffProd = await request(app)
      .post('/api/products')
      .set('Authorization', `Bearer ${sign(staffUser.id, 'staff')}`)
      .set('X-Department-Id', DEPT)
      .send({ name: 'Unauthorized Item', categoryId: 'cat-1' });
    expect(staffProd.status).toBe(403);

    const staffMove = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(staffUser.id, 'staff')}`)
      .set('X-Department-Id', DEPT)
      .send({ movementType: 'stock_in', items: [{ productId: 'prod-1', quantity: 1 }] });
    expect(staffMove.status).toBe(403);

    // Admin attempting to mutate a product from dept-2 is rejected with 403 inside transaction
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.product.findUnique.mockResolvedValueOnce({ id: 'prod-foreign', departmentId: 'dept-2' });
    const crossDept = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ movementType: 'stock_in', items: [{ productId: 'prod-foreign', quantity: 1 }] });
    expect(crossDept.status).toBe(403);
  });

  // Policy 5.5: CSV product import bans client row.id overwrite & stages with SHA-256 digest (zero live mutation)
  test('Policy 5.5: POST /api/products/import/csv rejects client row.id and stages valid rows with SHA-256 digest', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.category.findFirst.mockResolvedValue({ id: 'cat-1', name: 'Laptops', departmentId: DEPT });

    // Row attempting client ID overwrite is rejected
    const idOverwrite = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: 'id,name,category,currentStock\nprod-victim,Hijacked,Laptops,10' });
    expect(idOverwrite.status).toBe(400);
    expect(mp.product.update).not.toHaveBeenCalled();

    // Valid row is staged in ImportRequest without creating live Product rows
    mp.importRequest.create.mockResolvedValueOnce({ id: 'imp-1', status: 'pending' });
    const stagedRes = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: 'name,category,currentStock,unitPrice\nThinkPad X1,Laptops,5,1500' });

    expect(stagedRes.status).toBe(202);
    expect(stagedRes.body.staged).toBe(1);
    expect(stagedRes.body.created).toBe(0);
    expect(stagedRes.body.payloadSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(mp.product.create).not.toHaveBeenCalled();
  });

  // Policy 5.5: Fail-closed expiry, SHA-256 tamper rejection on approve, non-destructive reject
  test('Policy 5.5: overdue imports fail closed to expired; tampered SHA-256 aborts approve; reject never hard-deletes live records', async () => {
    // 1. Fail-closed expiry
    mp.importRequest.findMany.mockResolvedValueOnce([{ id: 'imp-old', productIds: ['p-pending'] }]);
    const expiredCount = await expireOverdueRequests();
    expect(expiredCount).toBe(1);
    expect(mp.importRequest.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ status: 'expired' }),
      }),
    );

    // 2. Tampered stagedPayload rejected with 409
    mp.user.findUnique.mockResolvedValue(superadmin);
    const genuinePayload = JSON.stringify([{ name: 'Genuine', categoryId: 'cat-1', currentStock: 2 }]);
    const genuineHash = crypto.createHash('sha256').update(genuinePayload).digest('hex');
    mp.importRequest.findUnique.mockResolvedValueOnce({
      id: 'imp-tampered',
      status: 'pending',
      productIds: [],
      stagedPayload: JSON.stringify([{ name: 'Tampered', categoryId: 'cat-1', currentStock: 9999 }]),
      payloadSha256: genuineHash,
      submittedBy: adminUser.id,
      expiresAt: new Date(Date.now() + 86_400_000),
    });

    const approveTampered = await request(app)
      .patch('/api/import-requests/imp-tampered/approve')
      .set('Authorization', `Bearer ${sign(superadmin.id, 'superadmin')}`);
    expect(approveTampered.status).toBe(409);
    expect(mp.product.create).not.toHaveBeenCalled();

    // 3. Reject never calls hard deleteMany on live tables
    mp.importRequest.findUnique.mockResolvedValueOnce({
      id: 'imp-rej',
      status: 'pending',
      productIds: ['p-live'],
      stagedPayload: null,
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    const rejRes = await request(app)
      .patch('/api/import-requests/imp-rej/reject')
      .set('Authorization', `Bearer ${sign(superadmin.id, 'superadmin')}`)
      .send({ reason: 'Rejected test' });
    expect(rejRes.status).toBe(200);
    expect(mp.product.deleteMany).not.toHaveBeenCalled();
    expect(mp.stockMovement.deleteMany).not.toHaveBeenCalled();
    expect(mp.stockDetail.deleteMany).not.toHaveBeenCalled();
  });

  // Policy 5.6: CSV formula injection neutralization
  test('Policy 5.6: sanitizeCsvCell and jsonToCsv neutralize =, +, -, @ formula prefixes', () => {
    expect(sanitizeCsvCell('=CMD|"/C calc"!A0')).toBe("'=CMD|\"/C calc\"!A0");
    expect(sanitizeCsvCell('+SUM(A1:A5)')).toBe("'+SUM(A1:A5)");
    expect(sanitizeCsvCell('-2+3')).toBe("'-2+3");
    expect(sanitizeCsvCell('@HYPERLINK("http://evil")')).toBe("'@HYPERLINK(\"http://evil\")");
    expect(sanitizeCsvCell('Safe Product Name')).toBe('Safe Product Name');

    const csv = jsonToCsv([{ name: '=HYPERLINK("http://evil","click")', stock: 5 }]);
    expect(csv).toContain("'=HYPERLINK");
  });
});
