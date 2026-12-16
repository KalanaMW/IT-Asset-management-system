import { Request, Response, NextFunction } from 'express';
import { ZodTypeAny } from 'zod';

/**
 * Policy 5.1: Strict server-side Zod schema validation middleware.
 * Rejects malformed types, out-of-range numbers, invalid enums, and unknown
 * (mass-assignment) properties (.strict()) with HTTP 400 before handlers run.
 */
export function validateBody(schema: ZodTypeAny) {
  return (req: Request, res: Response, next: NextFunction) => {
    const parsed = schema.safeParse(req.body ?? {});
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      const pathPrefix = firstIssue?.path?.length ? `${firstIssue.path.join('.')}: ` : '';
      const message = firstIssue
        ? `${pathPrefix}${firstIssue.message}`
        : 'Invalid request payload';
      return res.status(400).json({
        error: message,
        issues: parsed.error.issues.map(issue => ({
          path: issue.path.join('.'),
          code: issue.code,
          message: issue.message,
        })),
      });
    }
    req.body = parsed.data;
    return next();
  };
}
