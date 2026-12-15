import { Router, Request, Response, NextFunction } from 'express';
import prisma from '../utils/prisma';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { validatePassword } from '../utils/passwordPolicy';

const router = Router();

// Generate invite code (admin only)
router.post('/generate', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user || !['superadmin', 'admin'].includes(user.role)) {
      return res.status(403).json({ error: 'Only admins can generate invites' });
    }

    const { role = 'staff' } = req.body;
    // Superadmin can create any role, regular admin can only create staff
    if (user.role === 'admin' && !['staff'].includes(role)) {
      return res.status(403).json({ error: 'Admins can only create staff invites' });
    }
    if (!['superadmin', 'admin', 'staff'].includes(role)) {
      return res.status(400).json({ error: 'Invalid role' });
    }

    const code = crypto.randomBytes(16).toString('hex');
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

    const invite = await prisma.inviteCode.create({
      data: {
        code,
        role,
        createdBy: req.userId!,
        expiresAt,
      },
      include: { creator: { select: { id: true, name: true, email: true } } },
    });

    res.json({ id: invite.id, code: invite.code, role: invite.role, expiresAt: invite.expiresAt });
  } catch (error) {
    next(error);
  }
});

// List invites (admin only)
router.get('/', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user || !['superadmin', 'admin'].includes(user.role)) {
      return res.status(403).json({ error: 'Only admins can view invites' });
    }

    const whereClause = user.role === 'superadmin' ? {} : { createdBy: req.userId!, role: 'staff' as const };

    const page = Math.max(1, parseInt((req as any).query.page as string) || 1);
    const limit = Math.min(Math.max(1, parseInt((req as any).query.limit as string) || 50), 200);
    const skip = (page - 1) * limit;

    const [total, invites] = await Promise.all([
      prisma.inviteCode.count({ where: whereClause }),
      prisma.inviteCode.findMany({
        where: whereClause,
        include: { creator: { select: { id: true, name: true, email: true } } },
        orderBy: { createdAt: 'desc' },
        skip,
        take: limit,
      }),
    ]);

    res.json({ data: invites, total, page, limit });
  } catch (error) {
    next(error);
  }
});

// Revoke invite (admin only)
router.delete('/:id', authMiddleware, async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user || !['superadmin', 'admin'].includes(user.role)) {
      return res.status(403).json({ error: 'Only admins can revoke invites' });
    }

    const invite = await prisma.inviteCode.findUnique({ where: { id: req.params.id } });
    if (!invite) return res.status(404).json({ error: 'Invite not found' });
    if (invite.usedAt) return res.status(400).json({ error: 'Cannot revoke used invite' });
    if (user.role === 'admin' && (invite.createdBy !== req.userId || invite.role !== 'staff')) {
      return res.status(403).json({ error: 'Access denied' });
    }

    await prisma.inviteCode.delete({ where: { id: req.params.id } });
    res.json({ message: 'Invite revoked' });
  } catch (error) {
    next(error);
  }
});

// Validate invite code
router.post('/validate', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { code } = req.body;
    if (!code) return res.status(400).json({ error: 'Missing invite code' });

    const invite = await prisma.inviteCode.findUnique({ where: { code } });
    if (!invite) return res.status(404).json({ error: 'Invalid invite code' });
    if (invite.usedAt) return res.status(400).json({ error: 'Invite already used' });
    if (new Date() > invite.expiresAt) return res.status(400).json({ error: 'Invite expired' });

    res.json({ valid: true, role: invite.role });
  } catch (error) {
    next(error);
  }
});

// Redeem invite code to create account
router.post('/redeem', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { code, name, email, password } = req.body;

    if (!code || !name || !email || !password) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const pwError = validatePassword(password);
    if (pwError) return res.status(400).json({ error: pwError });

    // Hash password before opening transaction
    const hashedPassword = await bcrypt.hash(password, 10);

    // Policy 4.5: Atomic single-use invite redemption + user creation inside a single transaction
    const user = await prisma.$transaction(async (tx) => {
      const now = new Date();
      const invite = await tx.inviteCode.findUnique({ where: { code } });
      if (!invite) throw Object.assign(new Error('Invalid invite code'), { status: 404 });
      if (invite.usedAt) throw Object.assign(new Error('Invite already used'), { status: 409 });
      if (now > invite.expiresAt) throw Object.assign(new Error('Invite expired'), { status: 400 });

      const existingUser = await tx.user.findUnique({ where: { email } });
      if (existingUser) {
        throw Object.assign(new Error('Email already registered'), { status: 400 });
      }

      const claimed = await tx.inviteCode.updateMany({
        where: { id: invite.id, usedAt: null, expiresAt: { gt: now } },
        data: { usedAt: now, usedBy: 'claiming' },
      });
      if (claimed.count !== 1) {
        throw Object.assign(new Error('Invite already used'), { status: 409 });
      }

      const created = await tx.user.create({
        data: {
          name,
          email,
          passwordHash: hashedPassword,
          role: invite.role as 'admin' | 'staff',
          initialSetupComplete: true,
        },
      });

      await tx.inviteCode.update({
        where: { id: invite.id },
        data: { usedBy: created.id },
      });

      return created;
    });

    res.status(201).json({
      message: 'Account created successfully',
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
  } catch (error: any) {
    if (error?.status) return res.status(error.status).json({ error: error.message });
    next(error);
  }
});

export default router;
