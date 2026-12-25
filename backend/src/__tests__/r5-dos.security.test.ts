/**
 * Member 05 — R5 Denial of Service (DoS) Security Verification Suite (Policy Sections 8.1–8.6)
 * Owner: Ranasinghe R.A.D.P. (225087G)
 */
import request from 'supertest';
import app from '../app';
import prisma from '../utils/prisma';
import { buildSafeDatabaseUrl } from '../utils/prisma';
import {
  safeParsePlanJson,
  lockDepartmentGenerationForTest,
  resetActiveGenerations,
} from '../routes/floorPlans';
import { clearNotificationCache } from '../routes/notifications';
import { adminUser, DEPT, sign } from './testHelpers';

jest.mock('../utils/prisma', () => {
  const actual = jest.requireActual('../utils/prisma');
  const mock: any = {
    user: { findUnique: jest.fn() },
    product: {
      count: jest.fn().mockResolvedValue(0),
      findMany: jest.fn().mockResolvedValue([]),
    },
    location: {
      findFirst: jest.fn().mockResolvedValue(null),
      count: jest.fn().mockResolvedValue(0),
    },
    floorPlan: {
      count: jest.fn().mockResolvedValue(0),
      findMany: jest.fn().mockResolvedValue([]),
    },
    stockDetail: {
      count: jest.fn().mockResolvedValue(0),
      groupBy: jest.fn().mockResolvedValue([]),
      findMany: jest.fn().mockResolvedValue([]),
    },
    deployedStock: { count: jest.fn().mockResolvedValue(0) },
    stockMovement: { count: jest.fn().mockResolvedValue(0) },
    inviteCode: { count: jest.fn().mockResolvedValue(0) },
    importRequest: { count: jest.fn().mockResolvedValue(0) },
    exportRequest: { count: jest.fn().mockResolvedValue(0) },
    deleteRequest: { count: jest.fn().mockResolvedValue(0) },
    editRequest: { count: jest.fn().mockResolvedValue(0) },
    passwordChangeRequest: { count: jest.fn().mockResolvedValue(0) },
    auditLog: {
      findFirst: jest.fn().mockResolvedValue(null),
      create: jest.fn().mockResolvedValue({}),
    },
  };
  return {
    __esModule: true,
    default: mock,
    buildSafeDatabaseUrl: actual.buildSafeDatabaseUrl,
    checkDatabaseConnection: jest.fn().mockResolvedValue(undefined),
  };
});

const mp = prisma as any;

describe('R5 Denial of Service Controls (Member 05 — Policy 8.1–8.6)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    clearNotificationCache();
    resetActiveGenerations();
    mp.user.findUnique.mockResolvedValue(adminUser);
  });

  // Policy 8.2: Oversized payload (> 2MB) on standard API route returns clean 413 Payload Too Large
  test('Policy 8.2: POST /api/categories rejects >2MB payload with clean 413 JSON response', async () => {
    const token = sign(adminUser.id, 'admin');
    const oversized = 'A'.repeat(2_300_000);

    const res = await request(app)
      .post('/api/categories')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT)
      .send({ name: 'Huge', description: oversized });

    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/payload exceeds/i);
  });

  // Policy 8.3: Floor-plan pagination cap (max 50), summary default, fault-tolerant JSON parsing, concurrency lock
  test('Policy 8.3: GET /api/floor-plans caps limit at 50, survives corrupt planJson, and enforces generation lock (429)', async () => {
    const token = sign(adminUser.id, 'admin');
    mp.floorPlan.count.mockResolvedValue(2);
    mp.floorPlan.findMany.mockResolvedValue([
      { id: 'fp-1', name: 'Corrupt Floor', width: 800, height: 600, planJson: '{invalid-json' },
    ]);

    // Default summary pagination caps limit=500 down to 50
    const pageRes = await request(app)
      .get('/api/floor-plans?limit=500')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT);
    expect(pageRes.status).toBe(200);
    expect(pageRes.body.limit).toBe(50);

    // Fault-tolerant parsing prevents crash on corrupt planJson when includeObjects=true
    const parsedRes = await request(app)
      .get('/api/floor-plans?includeObjects=true&limit=50')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT);
    expect(parsedRes.status).toBe(200);
    expect(parsedRes.body.limit).toBe(10); // capped at 10 when hydrating objects
    expect(parsedRes.body.data[0].objects).toEqual([]);
    expect(parsedRes.body.data[0].parseError).toBe(true);
    expect(safeParsePlanJson('not-json')).toEqual({ objects: [], parseError: true });

    // Concurrency lock returns 429 + Retry-After when department already has in-flight generation
    lockDepartmentGenerationForTest(DEPT);
    const lockedRes = await request(app)
      .post('/api/floor-plans/auto-generate')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT)
      .send({ count: 2 });
    expect(lockedRes.status).toBe(429);
    expect(lockedRes.body.error).toMatch(/already in progress/i);
    expect(lockedRes.headers['retry-after']).toBe('30');
  });

  // Policy 8.4: Notifications use indexed count()/groupBy() (zero full-table findMany) and serve 45s TTL cache
  test('Policy 8.4: GET /api/notifications uses count/groupBy (no findMany) and caches responses (X-Cache: MISS -> HIT)', async () => {
    const token = sign(adminUser.id, 'admin');

    const first = await request(app)
      .get('/api/notifications')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT);

    expect(first.status).toBe(200);
    expect(first.headers['x-cache']).toBe('MISS');
    expect(mp.product.findMany).not.toHaveBeenCalled();
    expect(mp.stockDetail.findMany).not.toHaveBeenCalled();
    expect(mp.product.count).toHaveBeenCalled();
    expect(mp.stockDetail.groupBy).toHaveBeenCalled();

    const countCallsAfterFirst = mp.product.count.mock.calls.length;

    const second = await request(app)
      .get('/api/notifications/summary')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT);

    expect(second.status).toBe(200);
    expect(second.headers['x-cache']).toBe('HIT');
    expect(mp.product.count.mock.calls.length).toBe(countCallsAfterFirst);
  });

  // Policy 8.5: CSV import enforces 5,000-row cap
  test('Policy 8.5: POST /api/products/import/csv rejects CSV exceeding 5,000 rows with 400', async () => {
    const token = sign(adminUser.id, 'admin');
    const lines = ['name,category'];
    for (let i = 0; i < 5002; i++) lines.push(`Item${i},Cat`);
    const hugeCsv = lines.join('\n');

    const res = await request(app)
      .post('/api/products/import/csv')
      .set('Authorization', `Bearer ${token}`)
      .set('X-Department-Id', DEPT)
      .send({ csv: hugeCsv });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/5,000 rows/i);
  });

  // Policy 8.6: Database URL enforces connection_limit, pool_timeout, connect_timeout, statement_timeout
  test('Policy 8.6: buildSafeDatabaseUrl appends bounded pool and 10s statement_timeout parameters', () => {
    const hardened = buildSafeDatabaseUrl('postgresql://user:pass@localhost:5432/ims');
    expect(hardened).toContain('connection_limit=15');
    expect(hardened).toContain('pool_timeout=10');
    expect(hardened).toContain('connect_timeout=5');
    expect(hardened).toContain('statement_timeout=10000');
  });

  // Policy 8.1: Tiered rate limiters emit standard RateLimit-* headers and block bursts with 429
  // (Placed last because heavyComputeLimiter tracks 5 requests/15min across heavy endpoints)
  test('Policy 8.1: global apiLimiter emits RateLimit headers and heavyComputeLimiter blocks burst with 429', async () => {
    const token = sign(adminUser.id, 'admin');

    const healthRes = await request(app).get('/api/health');
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers['ratelimit-limit']).toBe('120');

    // 2 heavy calls already executed above (lock check + csv row cap); remaining 3 pass with 400, next hits 429
    let saw429 = false;
    let retryAfter: string | undefined;
    for (let i = 0; i < 6; i++) {
      const res = await request(app)
        .post('/api/floor-plans/auto-generate')
        .set('Authorization', `Bearer ${token}`)
        .set('X-Department-Id', DEPT)
        .send({ count: 99 }); // Exceeds MAX_AUTO_GEN_PLANS (4) -> 400 until limiter triggers 429
      if (res.status === 429) {
        saw429 = true;
        retryAfter = res.headers['retry-after'];
        break;
      }
      expect(res.status).toBe(400);
    }

    expect(saw429).toBe(true);
    expect(retryAfter).toBeDefined();
  });
});
