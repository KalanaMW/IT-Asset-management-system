import { Request, Response, NextFunction } from 'express';

/**
 * Policy 5.1: Strict server-side schema validation middleware.
 * Rejects malformed types, out-of-range numbers, invalid enums, and unknown
 * (mass-assignment) properties with HTTP 400 before route handlers execute.
 */
export interface ValidationResult<T = unknown> {
  ok: boolean;
  data?: T;
  error?: string;
}

export type SchemaValidator<T = unknown> = (input: unknown) => ValidationResult<T>;

export function validateBody<T>(validator: SchemaValidator<T>) {
  return (req: Request, res: Response, next: NextFunction) => {
    const result = validator(req.body);
    if (!result.ok) {
      return res.status(400).json({ error: result.error || 'Invalid request payload' });
    }
    if (result.data !== undefined) {
      req.body = result.data;
    }
    return next();
  };
}

export function rejectUnknownKeys(obj: Record<string, unknown>, allowedKeys: ReadonlySet<string>, context = 'payload'): string | null {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      return `Unknown or disallowed field "${key}" in ${context}`;
    }
  }
  return null;
}
