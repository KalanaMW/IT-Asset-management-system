/**
 * Member 01 — R1 Spoofing Identity Security Verification Suite (Policy Sections 4.1–4.7)
 * Owner: Mewanmith M.P.S. (225071D)
 */
import request from 'supertest';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import app from '../app';
import prisma from '../utils/prisma';
import { JWT_ISSUER, JWT_AUDIENCE } from '../middleware/auth';
import { sign } from './testHelpers';

jest.mock('../utils/prisma', () => {
  const mock: any = {
    user: {
      findFirst: jest.fn(),
      findUnique: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
    },
    inviteCode: {
      findUnique: jest.fn(),
      updateMany: jest.fn(),
      update: jest.fn(),
    },
    adminDepartment: { findMany: jest.fn().mockResolvedValue([]) },
    staffDepartment: { findMany: jest.fn().mockResolvedValue([]) },
    auditLog: {
      findFirst: jest.fn().mockResolvedValue(null),
      create: jest.fn().mockResolvedValue({}),
    },
  };
  mock.$transaction = jest.fn(async (cb: any) => (typeof cb === 'function' ? cb(mock) : cb));
  return { __esModule: true, default: mock };
});

jest.mock('bcryptjs', () => ({
  compare: jest.fn(),
  hash: jest.fn().mockResolvedValue('$2a$10$hashedpassword'),
}));

const mp = prisma as any;
const mockCompare = bcrypt.compare as jest.Mock;
const JWT_SECRET = process.env.JWT_SECRET!;

const baseUser = {
  id: 'user-r1-1',
  name: 'Alice Staff',
  email: 'alice@ims.local',
  passwordHash: '$2a$10$hashedpassword',
  role: 'staff',
  departmentId: 'dept-1',
  initialSetupComplete: true,
  failedLoginAttempts: 0,
  lockedUntil: null,
  tokenVersion: 0,
  adminDepartments: [],
  staffDepartments: [{ departmentId: 'dept-1' }],
};

describe('R1 Spoofing Identity Controls (Member 01 — Policy 4.1–4.7)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mp.auditLog.findFirst.mockResolvedValue(null);
    mp.auditLog.create.mockResolvedValue({});
    mp.adminDepartment.findMany.mockResolvedValue([]);
    mp.staffDepartment.findMany.mockResolvedValue([{ departmentId: 'dept-1' }]);
  });

  // Policy 4.1 & 4.2: Short-lived HS256 cookie-only JWT with iss/aud/tv claims
  test('Policy 4.1 & 4.2: login sets 1h HttpOnly Strict cookie with iss/aud/tv and omits token from JSON body', async () => {
    mp.user.findUnique.mockResolvedValue(baseUser);
    mp.user.update.mockResolvedValue(baseUser);
    mockCompare.mockResolvedValue(true);

    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: baseUser.email, password: 'ValidPassword1!' });

    expect(res.status).toBe(200);
    expect(res.body.token).toBeUndefined();
    const rawSetCookie = res.headers['set-cookie'] as string[] | string | undefined;
    const setCookie = Array.isArray(rawSetCookie) ? rawSetCookie : rawSetCookie ? [rawSetCookie] : [];
    const authCookie = setCookie.find(c => c.startsWith('token='));
    expect(authCookie).toBeDefined();
    expect(authCookie).toMatch(/HttpOnly/i);
    expect(authCookie).toMatch(/SameSite=Strict/i);
    expect(authCookie).toMatch(/Max-Age=3600/i);

    const rawToken = authCookie!.split(';')[0].replace('token=', '');
    const decoded = jwt.verify(rawToken, JWT_SECRET, {
      algorithms: ['HS256'],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    }) as any;
    expect(decoded.exp - decoded.iat).toBe(3600);
    expect(decoded.tv).toBe(0);
    expect(decoded.iss).toBe('ims-api');
    expect(decoded.aud).toBe('ims-web');
  });

  // Policy 4.1: Tokens with wrong issuer, audience, or missing tv claim are rejected
  test('Policy 4.1: authMiddleware rejects tokens with wrong issuer/audience or missing tv claim', async () => {
    mp.user.findUnique.mockResolvedValue(baseUser);

    const badIss = jwt.sign({ userId: baseUser.id, role: 'staff', tv: 0 }, JWT_SECRET, {
      algorithm: 'HS256',
      issuer: 'evil-issuer',
      audience: JWT_AUDIENCE,
    });
    const res1 = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${badIss}`);
    expect(res1.status).toBe(401);

    const noTv = jwt.sign({ userId: baseUser.id, role: 'staff' }, JWT_SECRET, {
      algorithm: 'HS256',
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    });
    const res2 = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${noTv}`);
    expect(res2.status).toBe(401);
  });

  // Policy 4.3: Logout increments tokenVersion and blocks replay of previous JWT
  test('Policy 4.3: logout increments tokenVersion and replaying prior JWT returns 401', async () => {
    const oldToken = sign(baseUser.id, 'staff', 0);
    mp.user.update.mockResolvedValue({ ...baseUser, tokenVersion: 1 });

    const logoutRes = await request(app)
      .post('/api/auth/logout')
      .set('Cookie', [`token=${oldToken}`]);

    expect(logoutRes.status).toBe(200);
    expect(mp.user.update).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: baseUser.id },
        data: { tokenVersion: { increment: 1 } },
      }),
    );

    // Replaying oldToken (tv=0) when DB now has tokenVersion=1 must fail with 401
    mp.user.findUnique.mockResolvedValue({ ...baseUser, tokenVersion: 1 });
    const replayRes = await request(app)
      .get('/api/auth/me')
      .set('Cookie', [`token=${oldToken}`]);
    expect(replayRes.status).toBe(401);
  });

  // Policy 4.3 & 4.4: /change-password increments tokenVersion and enforces passwordLimiter
  test('Policy 4.3 & 4.4: POST /api/auth/change-password increments tokenVersion and emits rate-limit headers', async () => {
    const token = sign(baseUser.id, 'staff', 0);
    mp.user.findUnique.mockResolvedValue(baseUser);
    mockCompare.mockResolvedValue(true);
    mp.user.update.mockResolvedValue({ ...baseUser, tokenVersion: 1 });

    const res = await request(app)
      .post('/api/auth/change-password')
      .set('Cookie', [`token=${token}`])
      .send({ currentPassword: 'OldPassword1!', newPassword: 'NewPassword2!' });

    expect(res.status).toBe(200);
    expect(res.headers['ratelimit-limit']).toBeDefined();
    expect(mp.user.update).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: baseUser.id },
        data: expect.objectContaining({ tokenVersion: { increment: 1 } }),
      }),
    );
  });

  // Policy 4.4: Uniform anti-enumeration login errors & active lockout enforcement in authMiddleware
  test('Policy 4.4: login returns identical 401 message for missing user vs wrong password and blocks locked JWTs', async () => {
    mp.user.findUnique.mockResolvedValueOnce(null);
    mockCompare.mockResolvedValue(false);
    const unknownRes = await request(app)
      .post('/api/auth/login')
      .send({ email: 'nobody@ims.local', password: 'WrongPassword1!' });

    mp.user.findUnique.mockResolvedValueOnce(baseUser);
    mp.user.update.mockResolvedValue({ ...baseUser, failedLoginAttempts: 1 });
    const wrongPwRes = await request(app)
      .post('/api/auth/login')
      .send({ email: baseUser.email, password: 'WrongPassword1!' });

    expect(unknownRes.status).toBe(401);
    expect(wrongPwRes.status).toBe(401);
    expect(unknownRes.body.error).toBe('Invalid credentials');
    expect(wrongPwRes.body.error).toBe('Invalid credentials');

    // Locked account cannot continue using an already-issued JWT
    const token = sign(baseUser.id, 'staff', 0);
    mp.user.findUnique.mockResolvedValueOnce({
      ...baseUser,
      lockedUntil: new Date(Date.now() + 10 * 60 * 1000),
    });
    const lockedJwtRes = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${token}`);
    expect(lockedJwtRes.status).toBe(401);
  });

  // Policy 4.5: Atomic single-use invite redemption blocks TOCTOU double-redemption
  test('Policy 4.5: POST /api/invites/redeem returns 409 when atomic claim loses race (count === 0)', async () => {
    mp.inviteCode.findUnique.mockResolvedValue({
      id: 'inv-1',
      code: 'abc123',
      role: 'admin',
      usedAt: null,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    });
    mp.user.findUnique.mockResolvedValue(null);
    mp.inviteCode.updateMany.mockResolvedValue({ count: 0 }); // Simulated concurrent winner

    const res = await request(app)
      .post('/api/invites/redeem')
      .send({
        code: 'abc123',
        name: 'Race Attacker',
        email: 'race@ims.local',
        password: 'StrongPassword1!',
      });

    expect(res.status).toBe(409);
    expect(mp.user.create).not.toHaveBeenCalled();
  });

  // Policy 4.6: Bootstrap endpoint never echoes temporaryPassword in HTTP JSON
  test('Policy 4.6: POST /api/auth/ensure-superadmin omits plaintext temporaryPassword from HTTP response', async () => {
    mp.user.findFirst.mockResolvedValue(null);
    mp.user.create.mockResolvedValue({ id: 'sa-new', email: 'admin@ims.local', role: 'superadmin' });

    const res = await request(app).post('/api/auth/ensure-superadmin');
    expect(res.status).toBe(200);
    expect(res.body.created).toBe(true);
    expect(res.body.temporaryPassword).toBeUndefined();
  });

  // Policy 4.2, 4.3, 4.5: Register atomic invite redemption, invites/redeem happy & error paths, initial setup & logout fallback
  test('Policy 4.2, 4.3 & 4.5: register & invite redeem enforce atomic single-use invites, cookie-only JWTs, and setup revocation', async () => {
    // 1. POST /api/auth/register with valid inviteCode -> 200, cookie-only JWT, marks invite usedBy created.id
    const future = new Date(Date.now() + 60 * 60 * 1000);
    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce({ id: 'inv-ok', code: 'GOOD1', role: 'admin', usedAt: null, expiresAt: future });
    mp.inviteCode.updateMany.mockResolvedValueOnce({ count: 1 });
    mp.user.create.mockResolvedValueOnce({ id: 'u-new', name: 'Bob', email: 'bob@ims.local', role: 'admin', departmentId: null, initialSetupComplete: true, tokenVersion: 0 });
    mp.inviteCode.update.mockResolvedValueOnce({ id: 'inv-ok', usedBy: 'u-new' });

    const regOk = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Bob', email: 'bob@ims.local', password: 'StrongPassword1!', inviteCode: 'GOOD1' });
    expect(regOk.status).toBe(200);
    expect(regOk.body.token).toBeUndefined();
    expect(regOk.headers['set-cookie']).toBeDefined();

    // 2. Register invite error paths: invalid (400), already used (409), expired (400), concurrent race (409)
    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce(null);
    const regBad = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Bob', email: 'b2@ims.local', password: 'StrongPassword1!', inviteCode: 'NOPE' });
    expect(regBad.status).toBe(400);

    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce({ id: 'inv-u', code: 'USED', role: 'staff', usedAt: new Date(), expiresAt: future });
    const regUsed = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Bob', email: 'b3@ims.local', password: 'StrongPassword1!', inviteCode: 'USED' });
    expect(regUsed.status).toBe(409);

    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce({ id: 'inv-e', code: 'EXP', role: 'staff', usedAt: null, expiresAt: new Date(Date.now() - 1000) });
    const regExp = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Bob', email: 'b4@ims.local', password: 'StrongPassword1!', inviteCode: 'EXP' });
    expect(regExp.status).toBe(400);

    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce({ id: 'inv-r', code: 'RACE', role: 'staff', usedAt: null, expiresAt: future });
    mp.inviteCode.updateMany.mockResolvedValueOnce({ count: 0 });
    const regRace = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Bob', email: 'b5@ims.local', password: 'StrongPassword1!', inviteCode: 'RACE' });
    expect(regRace.status).toBe(409);

    // 3. POST /api/invites/redeem happy path (201) + duplicate email (400) + missing invite (404)
    mp.inviteCode.findUnique.mockResolvedValueOnce({ id: 'inv-2', code: 'GOOD2', role: 'staff', usedAt: null, expiresAt: future });
    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.updateMany.mockResolvedValueOnce({ count: 1 });
    mp.user.create.mockResolvedValueOnce({ id: 'u-inv', name: 'Carol', email: 'carol@ims.local', role: 'staff' });
    mp.inviteCode.update.mockResolvedValueOnce({ id: 'inv-2', usedBy: 'u-inv' });
    const redOk = await request(app)
      .post('/api/invites/redeem')
      .send({ code: 'GOOD2', name: 'Carol', email: 'carol@ims.local', password: 'StrongPassword1!' });
    expect(redOk.status).toBe(201);

    mp.user.findUnique.mockResolvedValueOnce({ id: 'existing' });
    const redDup = await request(app)
      .post('/api/invites/redeem')
      .send({ code: 'GOOD2', name: 'Carol', email: 'carol@ims.local', password: 'StrongPassword1!' });
    expect(redDup.status).toBe(400);

    mp.user.findUnique.mockResolvedValueOnce(null);
    mp.inviteCode.findUnique.mockResolvedValueOnce(null);
    const red404 = await request(app)
      .post('/api/invites/redeem')
      .send({ code: 'MISSING', name: 'Carol', email: 'carol@ims.local', password: 'StrongPassword1!' });
    expect(red404.status).toBe(404);

    // 4. POST /api/auth/complete-initial-setup increments tokenVersion & sets cookie without JSON token
    const saUninit = {
      id: 'sa-init',
      name: 'Super',
      email: 'init@ims.local',
      role: 'superadmin',
      departmentId: null,
      initialSetupComplete: false,
      tokenVersion: 0,
      lockedUntil: null,
      adminDepartments: [],
      staffDepartments: [],
    };
    mp.user.findUnique.mockImplementation(async ({ where }: any) => {
      if (where.id === 'sa-init') return saUninit;
      return null;
    });
    mp.user.update.mockResolvedValueOnce({ ...saUninit, email: 'sa-new@ims.local', name: 'Admin Final', initialSetupComplete: true, tokenVersion: 1 });
    const setupRes = await request(app)
      .post('/api/auth/complete-initial-setup')
      .set('Authorization', `Bearer ${sign('sa-init', 'superadmin', 0)}`)
      .send({ newEmail: 'sa-new@ims.local', newPassword: 'StrongPassword1!', newName: 'Admin Final' });
    expect(setupRes.status).toBe(200);
    expect(setupRes.body.token).toBeUndefined();

    // 5. Logout with invalid token gracefully clears cookie (200)
    const badLogout = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', 'Bearer malformed.jwt.token');
    expect(badLogout.status).toBe(200);
  });
});
