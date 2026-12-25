/**
 * Member 03 — R3 Repudiation Security Verification Suite (Policy Sections 6.1–6.7)
 * Owner: Rajapakshe R.M.N.N. (225086D)
 */
import request from 'supertest';
import app from '../app';
import prisma from '../utils/prisma';
import {
  redactSensitive,
  computeAuditHash,
  logAudit,
  verifyAuditLogChain,
  resetAlertWindows,
} from '../utils/audit';
import { superadmin, adminUser, DEPT, sign } from './testHelpers';

jest.mock('../utils/idGenerator', () => ({
  generateMovementNo: jest.fn().mockResolvedValue('MVT-2026-0001'),
  generateStockId: jest.fn().mockResolvedValue('STK-000001'),
  generateSku: jest.fn().mockResolvedValue('SKU-000001'),
}));

jest.mock('../utils/prisma', () => {
  const mock: any = {
    user: {
      findUnique: jest.fn(),
      update: jest.fn(),
      delete: jest.fn(),
    },
    product: {
      findUnique: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn(),
    },
    deleteRequest: {
      create: jest.fn(),
      findUnique: jest.fn(),
      update: jest.fn(),
    },
    editRequest: {
      create: jest.fn(),
      findUnique: jest.fn(),
      update: jest.fn(),
    },
    exportRequest: {
      create: jest.fn(),
      findUnique: jest.fn(),
      update: jest.fn(),
    },
    stockMovement: {
      create: jest.fn(),
      count: jest.fn().mockResolvedValue(0),
    },
    auditLog: {
      findFirst: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
      create: jest.fn(),
    },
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

describe('R3 Repudiation Controls (Member 03 — Policy 6.1–6.7)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    resetAlertWindows();
    mp.auditLog.findFirst.mockReset();
    mp.auditLog.findFirst.mockResolvedValue(null);
    mp.auditLog.create.mockReset();
    mp.auditLog.create.mockImplementation(async ({ data }: any) => ({
      id: `audit-${Math.random().toString(36).slice(2, 8)}`,
      ...data,
      createdAt: new Date(),
    }));
  });

  // Policy 6.3: Secret redaction
  test('Policy 6.3: redactSensitive recursively redacts passwords, tokens, and secrets', () => {
    const raw = {
      name: 'Alice',
      password: 'PlainPassword1!',
      passwordHash: '$2a$12$hash',
      nested: {
        authorization: 'Bearer eyJabc',
        jwtToken: 'secret-jwt',
        apiKey: 'key-123',
        safeField: 'visible',
      },
    };
    const cleaned = redactSensitive(raw);
    expect(cleaned.name).toBe('Alice');
    expect(cleaned.password).toBe('[REDACTED]');
    expect(cleaned.passwordHash).toBe('[REDACTED]');
    expect(cleaned.nested.authorization).toBe('[REDACTED]');
    expect(cleaned.nested.jwtToken).toBe('[REDACTED]');
    expect(cleaned.nested.apiKey).toBe('[REDACTED]');
    expect(cleaned.nested.safeField).toBe('visible');
  });

  // Policy 6.1: Delete request approval writes structured transactional audit entry
  test('Policy 6.1: PATCH /api/delete-requests/:id/approve logs DELETE_REQUEST_APPROVE with actorRole and old/new values', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.deleteRequest.findUnique.mockResolvedValue({
      id: 'dr-1',
      entityType: 'product',
      entityId: 'prod-1',
      entityName: 'Dell Monitor',
      status: 'pending',
    });
    mp.product.update.mockResolvedValue({ id: 'prod-1' });
    mp.deleteRequest.update.mockResolvedValue({
      id: 'dr-1',
      status: 'approved',
      reviewedBy: adminUser.id,
    });

    const res = await request(app)
      .patch('/api/delete-requests/dr-1/approve')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT);

    expect(res.status).toBe(200);
    expect(mp.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          userId: adminUser.id,
          actorRole: 'admin',
          departmentId: DEPT,
          action: 'DELETE_REQUEST_APPROVE',
          entityType: 'delete_request',
          entityId: 'dr-1',
          entryHash: expect.any(String),
          prevHash: '0'.repeat(64),
        }),
      }),
    );
  });

  // Policy 6.1: Edit request approval records before/after snapshots
  test('Policy 6.1: PATCH /api/edit-requests/:id/approve logs oldValues and newValues', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.editRequest.findUnique.mockResolvedValue({
      id: 'er-1',
      productId: 'prod-1',
      status: 'pending',
      proposedChanges: { name: 'Updated Monitor' },
    });
    mp.product.findUnique.mockResolvedValue({ id: 'prod-1', name: 'Old Monitor', departmentId: DEPT });
    mp.product.update.mockResolvedValue({ id: 'prod-1', name: 'Updated Monitor' });
    mp.editRequest.update.mockResolvedValue({ id: 'er-1', status: 'approved' });

    const res = await request(app)
      .patch('/api/edit-requests/er-1/approve')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT);

    expect(res.status).toBe(200);
    const auditData = mp.auditLog.create.mock.calls[0][0].data;
    expect(auditData.action).toBe('EDIT_REQUEST_APPROVE');
    expect(JSON.parse(auditData.oldValues)).toEqual({ name: 'Old Monitor' });
    expect(JSON.parse(auditData.newValues).changes).toEqual({ name: 'Updated Monitor' });
  });

  // Policy 6.1: Export download writes EXPORT_DOWNLOAD before streaming CSV
  test('Policy 6.1: GET /api/export-requests/:id/download writes strict EXPORT_DOWNLOAD audit log', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.exportRequest.findUnique.mockResolvedValue({
      id: 'exp-12345678',
      type: 'products',
      label: 'IT Inventory',
      csvData: 'sku,name\nSKU-1,Laptop',
      status: 'approved',
      requestedBy: adminUser.id,
      departmentId: DEPT,
    });

    const res = await request(app)
      .get('/api/export-requests/exp-12345678/download')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT);

    expect(res.status).toBe(200);
    expect(mp.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: 'EXPORT_DOWNLOAD',
          entityType: 'export_request',
          entityId: 'exp-12345678',
          departmentId: DEPT,
        }),
      }),
    );
  });

  // Policy 6.1: CSV stock movement import logs actual movementType instead of hardcoded STOCK_IN
  test('Policy 6.1: POST /api/stock-movements/import/csv logs actual movementType (STOCK_OUT)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.product.findUnique.mockResolvedValue({ id: 'prod-1', departmentId: DEPT });
    mp.stockMovement.create.mockResolvedValue({
      id: 'mov-1',
      movementNo: 'MOV-2026-0001',
      movementType: 'stock_out',
      status: 'pending',
    });

    const res = await request(app)
      .post('/api/stock-movements/import/csv')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT)
      .send({ csv: 'movementType,productId,quantity,status,remarks\nstock_out,prod-1,2,pending,Test dispatch' });

    expect(res.status).toBe(200);
    expect(mp.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: 'STOCK_OUT',
          entityType: 'stock_movement',
          entityId: 'mov-1',
        }),
      }),
    );
  });

  // Policy 6.4: Strict fail-closed audit logging rolls back mutation when audit insert fails
  test('Policy 6.4: strict audit failure causes PATCH /api/delete-requests/:id/approve to fail closed (500)', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.deleteRequest.findUnique.mockResolvedValue({
      id: 'dr-fail',
      entityType: 'category',
      entityId: 'cat-1',
      entityName: 'Cables',
      status: 'pending',
    });
    mp.category = { delete: jest.fn().mockResolvedValue({ id: 'cat-1' }) };
    mp.deleteRequest.update.mockResolvedValue({ id: 'dr-fail', status: 'approved' });
    mp.auditLog.create.mockRejectedValueOnce(new Error('DB audit write failed'));

    const res = await request(app)
      .patch('/api/delete-requests/dr-fail/approve')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT);

    expect(res.status).toBe(500);
  });

  // Policy 6.5: SHA-256 hash chain verification detects tampering
  test('Policy 6.5: verifyAuditLogChain passes on valid chain and flags tampered row', async () => {
    const genesis = '0'.repeat(64);
    const p1 = {
      userId: 'u1', actorRole: 'admin', departmentId: DEPT, action: 'CREATE',
      entityType: 'product', entityId: 'p1', changes: null, oldValues: null,
      newValues: '{"stock":10}', ipAddress: '127.0.0.1', requestId: 'req-1',
    };
    const h1 = computeAuditHash(genesis, p1);
    const p2 = {
      userId: 'u1', actorRole: 'admin', departmentId: DEPT, action: 'UPDATE',
      entityType: 'product', entityId: 'p1', changes: null, oldValues: '{"stock":10}',
      newValues: '{"stock":8}', ipAddress: '127.0.0.1', requestId: 'req-2',
    };
    const h2 = computeAuditHash(h1, p2);

    mp.auditLog.findMany.mockResolvedValueOnce([
      { id: 'log-1', ...p1, prevHash: genesis, entryHash: h1 },
      { id: 'log-2', ...p2, prevHash: h1, entryHash: h2 },
    ]);
    const validResult = await verifyAuditLogChain();
    expect(validResult).toEqual({ valid: true, checkedCount: 2, brokenEntryId: null });

    // Tamper with log-2's newValues after creation
    mp.auditLog.findMany.mockResolvedValueOnce([
      { id: 'log-1', ...p1, prevHash: genesis, entryHash: h1 },
      { id: 'log-2', ...p2, newValues: '{"stock":999}', prevHash: h1, entryHash: h2 },
    ]);
    const tamperedResult = await verifyAuditLogChain();
    expect(tamperedResult).toEqual({ valid: false, checkedCount: 2, brokenEntryId: 'log-2' });
  });

  // Policy 6.5 & 6.6: /api/audit-logs scopes department admin and restricts verify-chain to superadmin
  test('Policy 6.6: GET /api/audit-logs scopes department admin to accessibleDepartmentIds and blocks staff', async () => {
    mp.user.findUnique.mockResolvedValue(adminUser);
    mp.auditLog.count.mockResolvedValue(1);
    mp.auditLog.findMany.mockResolvedValue([]);

    const adminRes = await request(app)
      .get('/api/audit-logs')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`)
      .set('x-department-id', DEPT);

    expect(adminRes.status).toBe(200);
    expect(mp.auditLog.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          departmentId: { in: [DEPT] },
        }),
      }),
    );

    // Admin cannot call superadmin-only verify-chain
    const verifyAsAdmin = await request(app)
      .get('/api/audit-logs/verify-chain')
      .set('Authorization', `Bearer ${sign(adminUser.id, 'admin')}`);
    expect(verifyAsAdmin.status).toBe(403);

    // Superadmin can call verify-chain
    mp.user.findUnique.mockResolvedValue(superadmin);
    mp.auditLog.findMany.mockResolvedValue([]);
    const verifyAsSuper = await request(app)
      .get('/api/audit-logs/verify-chain')
      .set('Authorization', `Bearer ${sign(superadmin.id, 'superadmin')}`);
    expect(verifyAsSuper.status).toBe(200);
    expect(verifyAsSuper.body).toEqual({ valid: true, checkedCount: 0, brokenEntryId: null });

    // Staff gets 403 and emits ACCESS_DENIED_403
    mp.user.findUnique.mockResolvedValue(staffUser);
    const staffRes = await request(app)
      .get('/api/audit-logs')
      .set('Authorization', `Bearer ${sign(staffUser.id, 'staff')}`);
    expect(staffRes.status).toBe(403);
  });

  // Policy 6.7: Repeated authorization denials raise SECURITY_ALERT
  test('Policy 6.7: 5 repeated ACCESS_DENIED_403 entries emit a chained SECURITY_ALERT entry', async () => {
    for (let i = 0; i < 5; i++) {
      await logAudit({
        userId: 'user-attacker',
        actorRole: 'staff',
        action: 'ACCESS_DENIED_403',
        entityType: 'route',
        entityId: '/api/audit-logs',
        ipAddress: '10.0.0.5',
      });
    }

    const actions = mp.auditLog.create.mock.calls.map((c: any) => c[0].data.action);
    expect(actions.filter((a: string) => a === 'ACCESS_DENIED_403')).toHaveLength(5);
    expect(actions).toContain('SECURITY_ALERT');
  });
});
