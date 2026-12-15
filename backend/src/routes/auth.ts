import { Router, Request, Response, NextFunction } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import type { UserRole } from '@prisma/client';
import prisma from '../utils/prisma';
import { logAudit, getRequestMeta } from '../utils/audit';
import { authLimiter, passwordLimiter } from '../middleware/rateLimiter';
import {
  authMiddleware,
  AuthRequest,
  getJwtSecret,
  JWT_ALGORITHM,
  JWT_ISSUER,
  JWT_AUDIENCE,
  JWT_EXPIRY,
} from '../middleware/auth';
import { validatePassword } from '../utils/passwordPolicy';

const router = Router();

const EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

function validateLogin(body: any): string | null {
  if (typeof body.email !== 'string' || typeof body.password !== 'string') return 'Invalid request body';
  if (!body.email.trim() || !body.password) return 'Missing email or password';
  if (!EMAIL_RE.test(body.email.trim())) return 'Invalid email format';
  if (body.password.length > 128) return 'Password too long';
  return null;
}

function validateRegister(body: any): string | null {
  if (typeof body.name !== 'string' || typeof body.email !== 'string' || typeof body.password !== 'string') return 'Invalid request body';
  if (!body.name.trim() || !body.email.trim() || !body.password) return 'Missing required fields';
  if (!EMAIL_RE.test(body.email.trim())) return 'Invalid email format';
  if (body.name.length > 100) return 'Name too long';
  if (body.password.length > 128) return 'Password too long';
  return null;
}

const DUMMY_PASSWORD_HASH = '$2a$10$CwTycUXWue0Thq9StjUM0uJ8l4aY6l6G2hY2w0E4p8X9Y1Z2a3b4c';

function signToken(userId: string, role: string, tokenVersion: number, departmentId?: string): string {
  return jwt.sign(
    { userId, role, departmentId, tv: tokenVersion },
    getJwtSecret(),
    {
      algorithm: JWT_ALGORITHM,
      expiresIn: JWT_EXPIRY,
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
    },
  );
}

function isLocalSetupRequest(req: Request): boolean {
  const address = req.ip || req.socket.remoteAddress || '';
  return ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(address);
}

const COOKIE_NAME = 'token';
const COOKIE_MAX_AGE = 60 * 60 * 1000; // 1 hour — matches short-lived JWT expiry (Policy 4.1)

function setAuthCookie(res: Response, token: string): void {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: COOKIE_MAX_AGE,
    path: '/',
  });
}

function clearAuthCookie(res: Response): void {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/',
  });
}

// Check if superadmin exists; create default if not
router.post('/ensure-superadmin', authLimiter, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bootstrapAllowed = process.env.NODE_ENV !== 'production' || process.env.ALLOW_SUPERADMIN_BOOTSTRAP === 'true';
    const remoteBootstrapAllowed = process.env.ALLOW_REMOTE_SUPERADMIN_BOOTSTRAP === 'true';
    if (!bootstrapAllowed || (!remoteBootstrapAllowed && !isLocalSetupRequest(req))) {
      return res.status(403).json({ error: 'Superadmin bootstrap is disabled' });
    }

    const existingSuperadmin = await prisma.user.findFirst({
      where: { role: 'superadmin' },
    });

    if (existingSuperadmin) {
      return res.json({ exists: true });
    }

    // Create default superadmin if none exists
    const temporaryPassword = process.env.DEFAULT_SUPERADMIN_PASSWORD || crypto.randomBytes(18).toString('base64url');
    const hashedPassword = await bcrypt.hash(temporaryPassword, 10);
    await prisma.user.create({
      data: {
        name: 'Superadmin',
        email: 'admin@ims.local',
        passwordHash: hashedPassword,
        role: 'superadmin',
        initialSetupComplete: false,
      },
    });

    // Policy 4.6: Never transmit plaintext bootstrap credentials over HTTP response bodies
    if (process.env.NODE_ENV !== 'production') {
      console.info('[bootstrap] Initial superadmin created for admin@ims.local. Retrieve password from secure server provisioning.');
    }

    res.json({
      exists: false,
      created: true,
      email: 'admin@ims.local',
      message: 'Temporary superadmin created. Retrieve credentials from server provisioning logs and complete initial setup immediately.',
    });
  } catch (error) {
    next(error);
  }
});

// Register — use invite code to get role; defaults to staff if no invite
router.post('/register', authLimiter, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const validationError = validateRegister(req.body);
    if (validationError) return res.status(400).json({ error: validationError });

    const { name, email, password, inviteCode } = req.body;

    const pwError = validatePassword(password);
    if (pwError) return res.status(400).json({ error: pwError });

    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing) return res.status(400).json({ error: 'User already exists' });

    const passwordHash = await bcrypt.hash(password, 10);

    // Policy 4.5: Atomic single-use invite redemption + user creation inside a single transaction
    const user = await prisma.$transaction(async (tx) => {
      let role: UserRole = 'staff';
      let claimedInviteId: string | null = null;

      if (inviteCode) {
        const now = new Date();
        const invite = await tx.inviteCode.findUnique({ where: { code: inviteCode } });
        if (!invite) throw Object.assign(new Error('Invalid invite code'), { status: 400 });
        if (invite.usedAt) throw Object.assign(new Error('Invite already used'), { status: 409 });
        if (now > invite.expiresAt) throw Object.assign(new Error('Invite expired'), { status: 400 });

        const claimResult = await tx.inviteCode.updateMany({
          where: { id: invite.id, usedAt: null, expiresAt: { gt: now } },
          data: { usedAt: now, usedBy: 'claiming' },
        });
        if (claimResult.count !== 1) {
          throw Object.assign(new Error('Invite already used'), { status: 409 });
        }

        role = invite.role;
        claimedInviteId = invite.id;
      }

      const created = await tx.user.create({
        data: { name, email, passwordHash, role, initialSetupComplete: true },
      });

      if (claimedInviteId) {
        await tx.inviteCode.update({
          where: { id: claimedInviteId },
          data: { usedBy: created.id },
        });
      }

      return created;
    });

    const token = signToken(user.id, user.role, user.tokenVersion ?? 0, user.departmentId ?? undefined);
    setAuthCookie(res, token);
    // Policy 4.2: Deliver JWT exclusively via HttpOnly cookie, never in JSON body
    res.json({
      user: { id: user.id, name: user.name, email: user.email, role: user.role, departmentId: user.departmentId, initialSetupComplete: user.initialSetupComplete }
    });
  } catch (error: any) {
    if (error?.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

// Login
router.post('/login', authLimiter, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const validationError = validateLogin(req.body);
    if (validationError) return res.status(400).json({ error: validationError });

    const { email, password } = req.body;

    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
      // Policy 4.4: Constant-time dummy comparison + uniform error to block account enumeration
      await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
      logAudit({ action: 'LOGIN_FAILURE', entityType: 'user', entityId: 'unknown', changes: { email, reason: 'invalid_credentials' }, ...getRequestMeta(req) });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (user.lockedUntil && user.lockedUntil > new Date()) {
      logAudit({ userId: user.id, action: 'LOGIN_FAILURE', entityType: 'user', entityId: user.id, changes: { email: user.email, reason: 'account_locked' }, ...getRequestMeta(req) });
      return res.status(429).json({ error: 'Too many failed login attempts. Please try again later.' });
    }

    const passwordMatch = await bcrypt.compare(password, user.passwordHash);
    if (!passwordMatch) {
      const attempts = (user.failedLoginAttempts ?? 0) + 1;
      const lockout = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null;
      await prisma.user.update({
        where: { id: user.id },
        data: { failedLoginAttempts: attempts, ...(lockout ? { lockedUntil: lockout } : {}) },
      });
      logAudit({ userId: user.id, action: 'LOGIN_FAILURE', entityType: 'user', entityId: user.id, changes: { email: user.email, name: user.name, attempts, locked: !!lockout }, ...getRequestMeta(req) });
      if (lockout) {
        return res.status(429).json({ error: 'Too many failed login attempts. Please try again later.' });
      }
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    await prisma.user.update({
      where: { id: user.id },
      data: { failedLoginAttempts: 0, lockedUntil: null },
    });
    logAudit({ userId: user.id, action: 'LOGIN_SUCCESS', entityType: 'user', entityId: user.id, changes: { email: user.email, name: user.name, role: user.role }, ...getRequestMeta(req) });

    const adminDepartments = user.role === 'admin' ? await prisma.adminDepartment.findMany({
      where: { userId: user.id },
      select: { departmentId: true, department: { select: { id: true, name: true, description: true } } },
    }) : [];

    const staffDepartments = user.role === 'staff' ? await prisma.staffDepartment.findMany({
      where: { userId: user.id },
      select: { departmentId: true, department: { select: { id: true, name: true, description: true } } },
    }) : [];

    const token = signToken(user.id, user.role, user.tokenVersion ?? 0, user.departmentId ?? undefined);
    setAuthCookie(res, token);
    // Policy 4.2: Deliver JWT exclusively via HttpOnly cookie, never in JSON body
    res.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        departmentId: user.departmentId,
        initialSetupComplete: user.initialSetupComplete,
        adminDepartments,
        staffDepartments,
      }
    });
  } catch (error) {
    next(error);
  }
});

// Get current user — protected by authMiddleware
router.get('/me', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user) return res.status(404).json({ error: 'User not found' });

    const adminDepartments = user.role === 'admin' ? await prisma.adminDepartment.findMany({
      where: { userId: user.id },
      select: { departmentId: true, department: { select: { id: true, name: true, description: true } } },
    }) : [];

    const staffDepartments = user.role === 'staff' ? await prisma.staffDepartment.findMany({
      where: { userId: user.id },
      select: { departmentId: true, department: { select: { id: true, name: true, description: true } } },
    }) : [];

    res.json({
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      departmentId: user.departmentId,
      initialSetupComplete: user.initialSetupComplete,
      adminDepartments,
      staffDepartments,
    });
  } catch (error) {
    next(error);
  }
});

// Change own password — all authenticated users (Policy 4.3 & 4.4: rate-limited + revokes all prior tokens)
router.post('/change-password', passwordLimiter, authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const pwError = validatePassword(newPassword);
    if (pwError) return res.status(400).json({ error: pwError });

    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user) return res.status(404).json({ error: 'User not found' });

    const passwordMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!passwordMatch) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await prisma.user.update({
      where: { id: req.userId },
      data: { passwordHash, tokenVersion: { increment: 1 } },
    });
    clearAuthCookie(res);
    logAudit({ userId: req.userId, action: 'PASSWORD_CHANGE', entityType: 'user', entityId: req.userId!, ...getRequestMeta(req) });

    res.json({ message: 'Password changed successfully. Please log in again.' });
  } catch (error) {
    next(error);
  }
});

// Reset user password — superadmin only (set temporary password)
router.post('/reset-password/:userId', passwordLimiter, authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const requester = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!requester || requester.role !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can reset passwords' });
    }

    const { newPassword } = req.body;
    const pwError = validatePassword(newPassword);
    if (pwError) return res.status(400).json({ error: pwError });

    const targetUser = await prisma.user.findUnique({ where: { id: req.params.userId } });
    if (!targetUser) return res.status(404).json({ error: 'User not found' });

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await prisma.user.update({
      where: { id: req.params.userId },
      data: {
        passwordHash,
        tokenVersion: { increment: 1 },
        failedLoginAttempts: 0,
        lockedUntil: null,
      },
    });
    logAudit({ userId: req.userId, action: 'PASSWORD_RESET', entityType: 'user', entityId: req.params.userId, changes: { targetEmail: targetUser.email }, ...getRequestMeta(req) });

    res.json({ message: `Password reset for ${targetUser.email}` });
  } catch (error) {
    next(error);
  }
});

// Complete initial setup — change default email and password
router.post('/complete-initial-setup', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const { newEmail, newPassword, newName } = req.body;

    if (!newEmail || !newPassword || !newName) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const pwError = validatePassword(newPassword);
    if (pwError) return res.status(400).json({ error: pwError });

    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user) return res.status(404).json({ error: 'User not found' });

    if (user.role !== 'superadmin') {
      return res.status(403).json({ error: 'Only superadmin can complete initial setup' });
    }

    if (user.initialSetupComplete) {
      return res.status(400).json({ error: 'Initial setup already completed' });
    }

    // Check if new email is already taken
    const existingEmail = await prisma.user.findUnique({ where: { email: newEmail } });
    if (existingEmail && existingEmail.id !== user.id) {
      return res.status(400).json({ error: 'Email already in use' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    const updatedUser = await prisma.user.update({
      where: { id: user.id },
      data: {
        email: newEmail,
        passwordHash,
        name: newName,
        initialSetupComplete: true,
        tokenVersion: { increment: 1 },
      },
    });

    const token = signToken(updatedUser.id, updatedUser.role, updatedUser.tokenVersion ?? 1, updatedUser.departmentId ?? undefined);
    setAuthCookie(res, token);
    res.json({
      user: {
        id: updatedUser.id,
        name: updatedUser.name,
        email: updatedUser.email,
        role: updatedUser.role,
        departmentId: updatedUser.departmentId,
        initialSetupComplete: updatedUser.initialSetupComplete,
      },
    });
  } catch (error) {
    next(error);
  }
});

// Policy 4.3: Server-side token revocation on logout by incrementing tokenVersion
router.post('/logout', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bearerToken = req.headers.authorization?.split(' ')[1];
    const cookieToken = req.cookies?.token as string | undefined;
    const token = bearerToken || cookieToken;
    if (token) {
      try {
        const decoded = jwt.verify(token, getJwtSecret(), {
          algorithms: [JWT_ALGORITHM],
          issuer: JWT_ISSUER,
          audience: JWT_AUDIENCE,
        }) as { userId: string };
        if (decoded.userId) {
          await prisma.user.update({
            where: { id: decoded.userId },
            data: { tokenVersion: { increment: 1 } },
          });
          logAudit({ userId: decoded.userId, action: 'LOGOUT', entityType: 'user', entityId: decoded.userId, ...getRequestMeta(req) });
        }
      } catch {
        // Ignore invalid/expired tokens during logout; still clear cookie
      }
    }
    clearAuthCookie(res);
    res.json({ message: 'Logged out' });
  } catch (error) {
    next(error);
  }
});

export default router;
