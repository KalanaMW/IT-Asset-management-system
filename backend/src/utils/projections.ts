/**
 * Member 04 (R4 — Information Disclosure, Policy 7.2)
 * Safe Prisma field projections preventing accidental serialization of
 * User.passwordHash, lockout metadata, or unrelated commercial fields.
 */

export const SAFE_USER_SELECT = {
  id: true,
  name: true,
  email: true,
  role: true,
  departmentId: true,
} as const;

export const SAFE_PRODUCT_SUMMARY = {
  id: true,
  sku: true,
  name: true,
  unit: true,
  status: true,
  departmentId: true,
} as const;

export const SAFE_PRODUCT_DETAIL = {
  id: true,
  sku: true,
  name: true,
  description: true,
  categoryId: true,
  departmentId: true,
  unit: true,
  supplier: true,
  unitPrice: true,
  status: true,
  category: { select: { id: true, name: true } },
  department: { select: { id: true, name: true } },
} as const;
