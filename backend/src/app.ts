import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import {
  authMiddleware,
  requireDepartmentScopedWriteAccess,
  requireSpecificDepartmentForWrite,
  requireDepartmentScopeOnRead,
} from './middleware/auth';
import { authLimiter, dangerLimiter, apiLimiter, heavyComputeLimiter, pollLimiter } from './middleware/rateLimiter';
import { requestLogger } from './middleware/requestLogger';
import authRoutes from './routes/auth';
import productsRoutes from './routes/products';
import categoriesRoutes from './routes/categories';
import locationsRoutes from './routes/locations';
import stockMovementsRoutes from './routes/stockMovements';
import stockDetailsRoutes from './routes/stockDetails';
import floorPlansRoutes from './routes/floorPlans';
import dashboardRoutes from './routes/dashboard';
import auditLogsRoutes from './routes/auditLogs';
import invitesRoutes from './routes/invites';
import usersRoutes from './routes/users';
import departmentsRoutes from './routes/departments';
import deleteRequestsRoutes from './routes/deleteRequests';
import editRequestsRoutes from './routes/editRequests';
import exportRequestsRoutes from './routes/exportRequests';
import notificationsRoutes from './routes/notifications';
import adminDepartmentsRoutes from './routes/adminDepartments';
import staffDepartmentsRoutes from './routes/staffDepartments';
import passwordRequestsRoutes from './routes/passwordRequests';
import settingsRoutes from './routes/settings';
import importRequestsRoutes from './routes/importRequests';
import verifyRequestsRoutes from './routes/verifyRequests';
import mapRoutes from './routes/map';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',')
  : ['http://localhost:5173', 'http://localhost:3000'];

app.use(requestLogger);
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
      styleSrc:   ["'self'", "'unsafe-inline'"],
      imgSrc:     ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", ...allowedOrigins],
    },
  },
}));
app.use(cors({ origin: allowedOrigins, credentials: true }));
app.use(cookieParser());

// Policy 8.2: Route-specific 5MB parser ONLY for explicit bulk import / floor-plan save routes
const largePayloadJson = express.json({ limit: '5mb' });
app.use('/api/products/import/csv', largePayloadJson);
app.use('/api/stock-movements/import/csv', largePayloadJson);
app.use('/api/floor-plans/import/csv', largePayloadJson);
app.use('/api/floor-plans', largePayloadJson);

// Policy 8.2: Reduce global JSON/urlencoded body limit from 50mb to 2mb
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

// Policy 8.1: Apply global API rate limiter and endpoint-specific heavy/poll limiters
app.use('/api/', apiLimiter);
app.use('/api/floor-plans/auto-generate', heavyComputeLimiter);
app.use('/api/products/import/csv', heavyComputeLimiter);
app.use('/api/stock-movements/import/csv', heavyComputeLimiter);
app.use('/api/floor-plans/import/csv', heavyComputeLimiter);

app.use('/api/auth', authRoutes);
app.use('/api/invites', authLimiter, invitesRoutes);

app.use('/api/products', authMiddleware, requireDepartmentScopeOnRead, requireDepartmentScopedWriteAccess, productsRoutes);
app.use('/api/categories', authMiddleware, requireDepartmentScopeOnRead, requireDepartmentScopedWriteAccess, categoriesRoutes);
app.use('/api/locations', authMiddleware, requireDepartmentScopeOnRead, requireDepartmentScopedWriteAccess, locationsRoutes);
app.use('/api/stock-movements', authMiddleware, requireDepartmentScopeOnRead, requireDepartmentScopedWriteAccess, stockMovementsRoutes);
app.use('/api/stock-details', authMiddleware, requireDepartmentScopeOnRead, requireDepartmentScopedWriteAccess, stockDetailsRoutes);
app.use('/api/floor-plans', authMiddleware, requireDepartmentScopeOnRead, requireSpecificDepartmentForWrite, floorPlansRoutes);
app.use('/api/dashboard', authMiddleware, requireDepartmentScopeOnRead, pollLimiter, dashboardRoutes);
app.use('/api/audit-logs', authMiddleware, auditLogsRoutes);
app.use('/api/users', authMiddleware, usersRoutes);
app.use('/api/departments', authMiddleware, departmentsRoutes);
app.use('/api/delete-requests', authMiddleware, deleteRequestsRoutes);
app.use('/api/edit-requests', authMiddleware, editRequestsRoutes);
app.use('/api/export-requests', authMiddleware, exportRequestsRoutes);
app.use('/api/notifications', authMiddleware, pollLimiter, notificationsRoutes);
app.use('/api/admin-departments', authMiddleware, adminDepartmentsRoutes);
app.use('/api/staff-departments', authMiddleware, staffDepartmentsRoutes);
app.use('/api/password-requests', authMiddleware, passwordRequestsRoutes);
app.use('/api/settings', authMiddleware, dangerLimiter, settingsRoutes);
app.use('/api/import-requests', authMiddleware, importRequestsRoutes);
app.use('/api/verify-requests', authMiddleware, verifyRequestsRoutes);
app.use('/api/map', authMiddleware, mapRoutes);

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.use((err: Error & { status?: number; type?: string; code?: string }, _req: Request, res: Response, _next: NextFunction) => {
  // Policy 8.2: Graceful 413 response on oversized payloads
  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({ error: 'Request payload exceeds the maximum allowed size limit.' });
  }
  const name = err.constructor.name;
  // Policy 8.6: Graceful 503 on database unavailability, pool exhaustion (P2024), or statement timeout
  if (
    name === 'PrismaClientInitializationError' ||
    err.code === 'P2024' ||
    err.message?.includes("Can't reach database") ||
    err.message?.toLowerCase().includes('statement timeout')
  ) {
    return res.status(503).json({ error: 'Service temporarily busy or database unavailable. Please retry shortly.' });
  }
  const status = (err as any).status || 500;
  const message = process.env.NODE_ENV === 'production' && status >= 500
    ? 'Internal server error'
    : err.message || 'Internal server error';
  res.status(status).json({ error: message });
});

export default app;
