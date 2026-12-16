/**
 * Member 02 — R2 Tampering Security Verification Suite (Deliverable 02, Table 4: Policy 5.1–5.7)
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
      findFirst: jest.fn(),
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
    auditLog: {
      findFirst: jest.fn().mockResolvedValue(null),
      create: jest.fn().mockResolvedValue({}),
    },
    $queryRaw: jest.fn(),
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

describe('R2 Tampering Controls (Member 02 — Deliverable 02 Table 4: Policy 5.1–5.7)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mp.auditLog.findFirst.mockResolvedValue(null);
    mp.auditLog.create.mockResolvedValue({});
    mp.stockMovement.updateMany.mockResolvedValue({ count: 1 });
    mp.importRequest.updateMany.mockResolvedValue({ count: 1 });
    mp.$queryRaw.mockResolvedValue([]);
  });

  // Policy 5.1: Strict Zod schemas on stockMovements, products, and importRequests
  test('Policy 5.1: strict Zod schemas reject negative stock_out sign-flip, product mass-assignment, and unknown importRequest fields', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    // 1. Negative quantity on stock_out with stockDetailId (sign-flip attack)
    const signFlip = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({
        movementType: 'stock_out',
        items: [{ productId: 'prod-1', stockDetailId: 'sd-1', quantity: -5 }],
      });
    expect(signFlip.status).toBe(400);
    expect(mp.stockMovement.create).not.toHaveBeenCalled();

    // 2. Mass-assignment of currentStock on PUT /api/products/:id
    const massAssign = await request(app)
      .put('/api/products/prod-1')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ name: 'Laptop', categoryId: 'cat-1', currentStock: 9999 });
    expect(massAssign.status).toBe(400);
    expect(massAssign.body.error).toMatch(/unrecognized|currentStock/i);

    // 3. Unknown field injection on PATCH /api/import-requests/:id/reject
    mp.user.findUnique.mockResolvedValue(superadmin);
    const badReject = await request(app)
      .patch('/api/import-requests/imp-1/reject')
      .set('Authorization', `Bearer ${sign(superadmin.id, 'superadmin')}`)
      .send({ reason: 'bad', status: 'approved' });
    expect(badReject.status).toBe(400);
    expect(badReject.body.error).toMatch(/unrecognized|status/i);
  });

  // Policy 5.2: Atomic transactional stock availability check with row locking (FOR UPDATE)
  test('Policy 5.2: POST /api/stock-movements locks product row FOR UPDATE inside prisma.$transaction and rejects insufficient stock', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.product.findUnique.mockResolvedValue({ id: 'prod-1', name: 'Switch', departmentId: DEPT, currentStock: 2 });
    mp.$queryRaw.mockResolvedValue([{ id: 'prod-1', name: 'Switch', currentStock: 2 }]);

    const res = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({
        movementType: 'stock_out',
        items: [{ productId: 'prod-1', quantity: 5 }],
      });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/Only 2 item\(s\) available/i);
    expect(mp.$transaction).toHaveBeenCalledTimes(1);
    expect(mp.$queryRaw).toHaveBeenCalled();
    expect(mp.stockMovement.create).not.toHaveBeenCalled();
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

  // Policy 5.4: CSV import bans client row.id, stages with SHA-256, rejects tampered approve, non-destructive reject
  test('Policy 5.4: CSV import bans client row.id, stages SHA-256 payload, aborts tampered approve (409), and reject never hard-deletes', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.category.findFirst.mockResolvedValue({ id: 'cat-1', name: 'Laptops', departmentId: DEPT });

    const idOverwrite = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: 'id,name,category,currentStock\nprod-victim,Hijacked,Laptops,10' });
    expect(idOverwrite.status).toBe(400);
    expect(mp.product.update).not.toHaveBeenCalled();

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

    // Tampered stagedPayload rejected with 409 on approve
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
      .set('Authorization', `Bearer ${sign(superadmin.id, 'superadmin')}`)
      .send({});
    expect(approveTampered.status).toBe(409);
    expect(mp.product.create).not.toHaveBeenCalled();

    // Reject discards staging without hard-deleting live tables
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

  // Policy 5.5: Overdue unreviewed ImportRequest records fail closed to expired (no autoApproveExpired)
  test('Policy 5.5: overdue import requests expire fail-closed to status=expired without publishing live products', async () => {
    mp.importRequest.findMany.mockResolvedValueOnce([{ id: 'imp-old', productIds: ['p-pending'] }]);
    const expiredCount = await expireOverdueRequests();
    expect(expiredCount).toBe(1);
    expect(mp.importRequest.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ status: 'expired' }),
      }),
    );
  });

  // Policy 5.6: Debug route removed (404), orphan movement CSV rejected (400), admin write gate & dept ownership (403)
  test('Policy 5.6: debug route returns 404, orphan CSV movements rejected (400), staff/cross-dept writes blocked (403)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);

    // 1. Debug route removed
    const debugRes = await request(app)
      .post('/api/products/prod-1/create-opening-stock')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ quantity: 50 });
    expect(debugRes.status).toBe(404);

    // 2. Orphan header-only movement CSV rejected
    const orphanCsv = await request(app)
      .post('/api/stock-movements/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: 'movementType,status,remarks\nstock_in,committed,Orphan header' });
    expect(orphanCsv.status).toBe(400);

    // 3. Staff blocked from direct writes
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

    // 4. Foreign-department productId inside movement rejected (403)
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.product.findUnique.mockResolvedValueOnce({ id: 'prod-foreign', departmentId: 'dept-2' });
    const crossDept = await request(app)
      .post('/api/stock-movements')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ movementType: 'stock_in', items: [{ productId: 'prod-foreign', quantity: 1 }] });
    expect(crossDept.status).toBe(403);
  });

  // Policy 5.7: Upload-side SHA-256 manifest verification & CSV formula neutralization
  test('Policy 5.7: upload verifies manifestSha256 (blocks tampered CSV with 400) and jsonToCsv neutralizes formulas', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.category.findFirst.mockResolvedValue({ id: 'cat-1', name: 'Laptops', departmentId: DEPT });
    mp.importRequest.create.mockResolvedValue({ id: 'imp-verified', status: 'pending' });

    const validCsv = 'name,category,currentStock\nMonitor,Laptops,3';
    const validSha = crypto.createHash('sha256').update(validCsv, 'utf8').digest('hex');

    // Mismatched SHA-256 manifest rejects upload immediately
    const badManifest = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: validCsv, manifestSha256: '0'.repeat(64) });
    expect(badManifest.status).toBe(400);
    expect(badManifest.body.error).toMatch(/SHA-256 manifest mismatch/i);

    // Matching SHA-256 manifest succeeds and stages
    const okManifest = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: validCsv, manifestSha256: validSha });
    expect(okManifest.status).toBe(202);

    // Formula neutralization (=, +, -, @)
    expect(sanitizeCsvCell('=CMD|"/C calc"!A0')).toBe("'=CMD|\"/C calc\"!A0");
    expect(sanitizeCsvCell('+SUM(A1:A5)')).toBe("'+SUM(A1:A5)");
    expect(sanitizeCsvCell('-2+3')).toBe("'-2+3");
    expect(sanitizeCsvCell('@HYPERLINK("http://evil")')).toBe("'@HYPERLINK(\"http://evil\")");
    expect(sanitizeCsvCell('Safe Product Name')).toBe('Safe Product Name');

    const csv = jsonToCsv([{ name: '=HYPERLINK("http://evil","click")', stock: 5 }]);
    expect(csv).toContain("'=HYPERLINK");
  });
});
